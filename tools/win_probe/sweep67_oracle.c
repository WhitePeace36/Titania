/*
 * sweep67_oracle.c - Sweep Pack 67: WIC/D2D-Geom/USP10/CertStore/ShellLink-PropSys Fuzzer #33
 *
 * Stateful multi-step fuzzing of imaging, geometry, script shaping, certificate stores and shell links
 * (200 x 5 = 1,000 steps):
 *   1. fuzz.wic_codec  (200 steps): WICImagingFactory CreateBitmapFromMemory (32bppBGRA/24bppBGR/8bppGray),
 *                                   format converter chains + CopyPixels hashes, scaler/clipper/flip-rotator,
 *                                   PNG/BMP/JPEG encode -> IStream -> CreateDecoderFromStream round trips
 *                                   (pixel hashes only for lossless codecs), invalid args/formats
 *   2. fuzz.d2d_geom   (200 steps): D2D1CreateFactory(SINGLE_THREADED) rect/rounded/ellipse/path geometries
 *                                   (AddLine/AddBezier), groups, transforms, GetBounds/ComputeArea/ComputeLength
 *                                   (quantised), Fill/StrokeContainsPoint (edge-stable), Compare/Combine, sink
 *                                   state errors
 *   3. fuzz.usp_script (200 steps): usp10 ScriptItemize/ScriptItemizeOpenType on LTR/RTL/mixed text, ScriptLayout
 *                                   maps, ScriptBreak attributes, ScriptGetProperties flags, ScriptIsComplex,
 *                                   ScriptStringAnalyse/ScriptStringOut/ScriptStringFree error paths
 *   4. fuzz.cert_store (200 steps): crypt32 memory store with self-built DER X.509 v1/v3 certificates: add
 *                                   dispositions, find by SHA1/subject/issuer/serial/any, enumerate, delete,
 *                                   duplicate, friendly-name/key-prov-info/hash properties, CertSaveStore
 *                                   (AS_STORE) -> serialized reload, CERT_CLOSE_STORE_CHECK_FLAG
 *   5. fuzz.lnk_prop   (200 steps): CLSID_ShellLink IShellLinkW setters/getters, IPersistStream Save/Load round
 *                                   trips, PSCreateMemoryPropertyStore IPropertyStore, PropVariantToInt32/String,
 *                                   PSGetPropertyKeyFromName/PSGetNameFromPropertyKey
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Each step reseeds
 * the RNG from (domain seed, step) and draws all its inputs before any API call or presence check, so a missing
 * DLL or export only changes that step's row. Only deterministic fields are logged (HRESULTs, GLE, invariants,
 * content hashes, quantised floats); never pointers, handles, paths, host names or timestamps. Shell link paths
 * point at a nonexistent C:\tt67 tree and saved links are compared field by field, never by raw bytes (they
 * may embed volume data).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <wincrypt.h>
#include <usp10.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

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

/* Per-step reseed: a step's draws never depend on which APIs earlier steps found. */
static void reseed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending the
 * pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW uses a
 * first-chance VEH + longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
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
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t fnv_ws(const WCHAR *s) { return fnv(s, wcslen(s) * sizeof(WCHAR)); }

static void hr_str(char *e, size_t n, HRESULT hr) { snprintf(e, n, "%08lX", (unsigned long)hr); }

/* float * scale rounded to an integer; (double)f * 10^k is exact, so every compiler/FPU agrees */
static long qd(float f, double scale)
{
    double d = (double)f * scale;
    if (d != d) return -999999L;
    if (d > 1e9) return 999999999L;
    if (d < -1e9) return -999999999L;
    return (long)floor(d + 0.5);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef void   *(WINAPI *PFN_CoTaskMemAlloc)(SIZE_T);
typedef void    (WINAPI *PFN_CoTaskMemFree)(void *);
typedef HRESULT (WINAPI *PFN_PropVariantClear)(void *);
static PFN_CoCreateInstance g_pCCI;
static PFN_CreateStreamOnHGlobal g_pCSOH;
static PFN_CoTaskMemAlloc g_pAlloc;
static PFN_CoTaskMemFree g_pFree;
static PFN_PropVariantClear g_pPVClear;

/* Deterministic filler that never touches g_rng (a step's draws stay fixed whatever its size). */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t x = seed | 1u;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; p[i] = (BYTE)(x >> 11); }
}

/* =========================================================================
 * DOMAIN 1: WIC bitmaps, transforms and codecs (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID SW_IID_WICFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
#define SW_WICFMT(last) { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,(last) } }
static const GUID kWicFmt[4] = {
    SW_WICFMT(0x0f), /* 32bppBGRA */
    SW_WICFMT(0x0c), /* 24bppBGR */
    SW_WICFMT(0x08), /* 8bppGray */
    SW_WICFMT(0xee), /* not a pixel format */
};
static const UINT kWicBpp[3] = { 4, 3, 1 };
static const GUID kWicCont[4] = {
    { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } }, /* PNG */
    { 0x0af1d87e, 0xfcfe, 0x4188, { 0xbd,0xeb,0xa7,0x90,0x64,0x71,0xcb,0xe3 } }, /* BMP */
    { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57 } }, /* JPEG */
    { 0x12345678, 0x9abc, 0xdef0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } }, /* no such container */
};
typedef struct { INT X, Y, Width, Height; } SW_WICRect;

typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCreate)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicGetSize)(void *, UINT *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicGetFmt)(void *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCopy)(void *, const SW_WICRect *, UINT, UINT, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicConvInit)(void *, void *, const GUID *, DWORD, void *, double, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCanConv)(void *, const GUID *, const GUID *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicScaleInit)(void *, void *, UINT, UINT, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicClipInit)(void *, void *, const SW_WICRect *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicFlipInit)(void *, void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicFromMem)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicFromSrc)(void *, void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCreateEnc)(void *, const GUID *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicDecStm)(void *, IStream *, const GUID *, DWORD, void **);

static void *g_wic, *g_wsrc;
static UINT g_sw, g_sh;
static int g_sfi;
static BYTE g_px[4 * 64 * 64], g_out[4 * 80 * 80];

static int wic_fmt_idx(const GUID *g)
{
    for (int i = 0; i < 3; i++) if (!memcmp(g, &kWicFmt[i], sizeof(GUID))) return i;
    return 99;
}

/* CopyPixels of a whole source in its own format: hash + size + format index. */
static HRESULT wic_hash(void *src, UINT *w, UINT *h, int *fi, uint32_t *hash)
{
    GUID f;
    *w = *h = 0; *fi = 99; *hash = 0;
    HRESULT hr = VCALL(src, 3, PFN_WicGetSize)(src, w, h);
    if (SUCCEEDED(hr)) hr = VCALL(src, 4, PFN_WicGetFmt)(src, &f);
    if (FAILED(hr)) return hr;
    *fi = wic_fmt_idx(&f);
    if (*fi == 99 || *w > 80 || *h > 80) return S_FALSE;
    UINT stride = *w * kWicBpp[*fi];
    hr = VCALL(src, 7, PFN_WicCopy)(src, NULL, stride, stride * *h, g_out);
    if (SUCCEEDED(hr)) *hash = fnv(g_out, (size_t)stride * *h);
    return hr;
}

/* src converted to 32bppBGRA, hashed (the common ground for codec round trips). */
static HRESULT wic_bgra_hash(void *src, uint32_t *hash)
{
    void *cv = NULL;
    UINT w, h;
    int fi;
    *hash = 0;
    HRESULT hr = VCALL(g_wic, 10, PFN_WicCreate)(g_wic, &cv);
    if (SUCCEEDED(hr)) hr = VCALL(cv, 8, PFN_WicConvInit)(cv, src, &kWicFmt[0], 0, NULL, 0.0, 0);
    if (SUCCEEDED(hr)) hr = wic_hash(cv, &w, &h, &fi, hash);
    com_rel(cv);
    return hr;
}

/* Encode src into an HGLOBAL stream with the container, decode frame 0 as 32bppBGRA. */
static HRESULT wic_roundtrip(void *src, const GUID *cont, int *stage, int *nego, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_EncInit)(void *, IStream *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NewFrame)(void *, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmInit)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSize)(void *, UINT, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSrc)(void *, void *, const SW_WICRect *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Commit)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFrame)(void *, UINT, void **);
    IStream *stm = NULL;
    void *enc = NULL, *frm = NULL, *bag = NULL, *dec = NULL, *df = NULL, *conv = NULL;
    GUID f;
    LARGE_INTEGER zero;
    UINT w = 0, h = 0;
    zero.QuadPart = 0;
    *stage = 0; *nego = 99; *out = NULL;
    HRESULT hr = VCALL(src, 3, PFN_WicGetSize)(src, &w, &h);
    if (SUCCEEDED(hr)) hr = VCALL(src, 4, PFN_WicGetFmt)(src, &f);
    if (SUCCEEDED(hr)) hr = g_pCSOH(NULL, TRUE, &stm);
    if (SUCCEEDED(hr)) { *stage = 1; hr = VCALL(g_wic, 8, PFN_WicCreateEnc)(g_wic, cont, NULL, &enc); }
    if (SUCCEEDED(hr)) { *stage = 2; hr = VCALL(enc, 3, PFN_EncInit)(enc, stm, 2 /* NoCache */); }
    if (SUCCEEDED(hr)) { *stage = 3; hr = VCALL(enc, 10, PFN_NewFrame)(enc, &frm, &bag); }
    if (SUCCEEDED(hr)) { *stage = 4; hr = VCALL(frm, 3, PFN_FrmInit)(frm, bag); }
    if (SUCCEEDED(hr)) { *stage = 5; hr = VCALL(frm, 4, PFN_FrmSize)(frm, w, h); }
    if (SUCCEEDED(hr)) { *stage = 6; hr = VCALL(frm, 6, PFN_FrmFmt)(frm, &f); *nego = wic_fmt_idx(&f); }
    if (SUCCEEDED(hr)) { *stage = 7; hr = VCALL(frm, 11, PFN_FrmSrc)(frm, src, NULL); }
    if (SUCCEEDED(hr)) { *stage = 8; hr = VCALL(frm, 12, PFN_Commit)(frm); }
    if (SUCCEEDED(hr)) { *stage = 9; hr = VCALL(enc, 11, PFN_Commit)(enc); }
    if (SUCCEEDED(hr)) { *stage = 10; hr = stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL); }
    if (SUCCEEDED(hr)) { *stage = 11; hr = VCALL(g_wic, 4, PFN_WicDecStm)(g_wic, stm, NULL, 0, &dec); }
    if (SUCCEEDED(hr)) { *stage = 12; hr = VCALL(dec, 13, PFN_GetFrame)(dec, 0, &df); }
    if (SUCCEEDED(hr)) { *stage = 13; hr = VCALL(g_wic, 10, PFN_WicCreate)(g_wic, &conv); }
    if (SUCCEEDED(hr)) { *stage = 14; hr = VCALL(conv, 8, PFN_WicConvInit)(conv, df, &kWicFmt[0], 0, NULL, 0.0, 0); }
    if (SUCCEEDED(hr)) { *stage = 15; *out = conv; conv = NULL; }
    com_rel(conv); com_rel(df); com_rel(dec); com_rel(bag); com_rel(frm); com_rel(enc);
    if (stm) stm->lpVtbl->Release(stm);
    return hr;
}

static void fuzz_wic_codec(void)
{
    HRESULT hf = g_pCCI && g_pCSOH ? g_pCCI(&SW_CLSID_WICFactory, NULL, 1, &SW_IID_WICFactory, &g_wic) : E_NOINTERFACE;
    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.wic_codec.%03d", step);
        reseed(0x5749433637434F44ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(17);
        uint32_t c = rng_u32(17);
        uint32_t d = rng_u32(8);
        uint32_t x = rng_u32(18);
        uint32_t y = rng_u32(18);
        uint32_t pseed = (uint32_t)rng_next();
        if (!g_wic) { hr_str(e, sizeof(e), hf); emit(k, "noapi", e, "-"); continue; }
        if (!g_wsrc) op = 0;
        HRESULT hr = S_OK;
        UINT dw = 0, dh = 0;
        int fi = 99;
        uint32_t hh = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            /* new source bitmap; d < 4 picks one malformed argument */
            uint32_t f = a % 3, w = 1 + b % 16, h = 1 + c % 16;
            UINT stride = w * kWicBpp[f];
            UINT bw = d == 1 ? 0 : w;
            UINT cb = d == 3 ? stride * h - 1 : stride * h;
            void *nb = NULL;
            fill_bytes(g_px, (size_t)stride * h, pseed);
            if (d == 0) stride -= 1;
            hr = VCALL(g_wic, 20, PFN_WicFromMem)(g_wic, bw, h, &kWicFmt[d == 2 ? 3 : f], stride, cb, g_px, &nb);
            if (nb) {
                wic_hash(nb, &dw, &dh, &fi, &hh);
                com_rel(g_wsrc); g_wsrc = nb; g_sw = w; g_sh = h; g_sfi = (int)f;
            }
            snprintf(val, sizeof(val), "src:%u:%u:%u:%u:%d", f, w, h, d, nb != NULL);
            snprintf(ex, sizeof(ex), "sz=%ux%u:f=%d:eq=%d", dw, dh, fi, nb ? hh == fnv(g_px, (size_t)w * kWicBpp[f] * h) : -1);
        } else if (op == 1) {
            /* converter to a (3 = bogus), optionally chained to c%3, or CopyPixels before Initialize */
            void *c1 = NULL, *c2 = NULL;
            BOOL can = 9;
            HRESULT h2 = E_FAIL, h3 = E_FAIL, hu = E_FAIL;
            hr = VCALL(g_wic, 10, PFN_WicCreate)(g_wic, &c1);
            if (c1) {
                if (d == 0) hu = VCALL(c1, 7, PFN_WicCopy)(c1, NULL, 4, 4, g_out);
                VCALL(c1, 9, PFN_WicCanConv)(c1, &kWicFmt[g_sfi], &kWicFmt[a], &can);
                hr = VCALL(c1, 8, PFN_WicConvInit)(c1, g_wsrc, &kWicFmt[a], 0, NULL, 0.0, 0);
                h2 = VCALL(c1, 8, PFN_WicConvInit)(c1, g_wsrc, &kWicFmt[a], 0, NULL, 0.0, 0); /* re-init */
            }
            if (SUCCEEDED(hr) && (d & 1)) {
                VCALL(g_wic, 10, PFN_WicCreate)(g_wic, &c2);
                if (c2) h3 = VCALL(c2, 8, PFN_WicConvInit)(c2, c1, &kWicFmt[c % 3], 0, NULL, 0.0, 0);
                if (SUCCEEDED(h3)) wic_hash(c2, &dw, &dh, &fi, &hh);
            } else if (SUCCEEDED(hr)) wic_hash(c1, &dw, &dh, &fi, &hh);
            com_rel(c2); com_rel(c1);
            snprintf(val, sizeof(val), "conv:%d>%u:%u:%d", g_sfi, a, d & 1 ? c % 3 : 9, can != 0);
            snprintf(ex, sizeof(ex), "uninit=%08lX:re=%08lX:chain=%08lX:sz=%ux%u:f=%d:h=%08X", (unsigned long)hu, (unsigned long)h2,
                     (unsigned long)h3, dw, dh, fi, hh);
        } else if (op == 2) {
            uint32_t nw = b * 2, nh = c * 2, nn = d & 1;
            void *sc = NULL;
            HRESULT hc = E_FAIL;
            hr = VCALL(g_wic, 11, PFN_WicCreate)(g_wic, &sc);
            if (sc) hr = VCALL(sc, 8, PFN_WicScaleInit)(sc, g_wsrc, nw, nh, nn ? 0 /* NearestNeighbor */ : 3 /* Fant */);
            if (sc && SUCCEEDED(hr)) hc = wic_hash(sc, &dw, &dh, &fi, &hh);
            com_rel(sc);
            snprintf(val, sizeof(val), "scale:%u:%u:%u", nw, nh, nn);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:f=%d:h=%08X", (unsigned long)hc, dw, dh, fi, nn ? hh : 0);
        } else if (op == 3) {
            SW_WICRect r;
            void *cl = NULL;
            HRESULT hc = E_FAIL;
            r.X = (INT)(b % (g_sw + 2)); r.Y = (INT)(c % (g_sh + 2));
            r.Width = (INT)(x % (g_sw + 2)); r.Height = (INT)(y % (g_sh + 2));
            if (d == 0) r.X = -1;
            hr = VCALL(g_wic, 12, PFN_WicCreate)(g_wic, &cl);
            if (cl) hr = VCALL(cl, 8, PFN_WicClipInit)(cl, g_wsrc, &r);
            if (cl && SUCCEEDED(hr)) hc = wic_hash(cl, &dw, &dh, &fi, &hh);
            com_rel(cl);
            snprintf(val, sizeof(val), "clip:%d,%d,%d,%d", r.X, r.Y, r.Width, r.Height);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:h=%08X", (unsigned long)hc, dw, dh, hh);
        } else if (op == 4) {
            static const DWORD kOpt[8] = { 0, 1, 2, 3, 8, 0x10, 0x18, 0x9 };
            void *fr = NULL;
            HRESULT hc = E_FAIL;
            hr = VCALL(g_wic, 13, PFN_WicCreate)(g_wic, &fr);
            if (fr) hr = VCALL(fr, 8, PFN_WicFlipInit)(fr, g_wsrc, kOpt[d]);
            if (fr && SUCCEEDED(hr)) hc = wic_hash(fr, &dw, &dh, &fi, &hh);
            com_rel(fr);
            snprintf(val, sizeof(val), "flip:%lX", (unsigned long)kOpt[d]);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:h=%08X", (unsigned long)hc, dw, dh, hh);
        } else if (op == 5 || op == 6) {
            int stage = 0, nego = 99;
            void *conv = NULL;
            uint32_t orig = 0;
            hr = wic_roundtrip(g_wsrc, &kWicCont[a], &stage, &nego, &conv);
            HRESULT hc = conv ? wic_hash(conv, &dw, &dh, &fi, &hh) : E_FAIL;
            com_rel(conv);
            wic_bgra_hash(g_wsrc, &orig);
            int lossless = a < 2;
            snprintf(val, sizeof(val), "codec:%u:%d:%d:%d", a, g_sfi, stage, nego);
            snprintf(ex, sizeof(ex), "dec=%08lX:sz=%d:eq=%d:h=%08X", (unsigned long)hc, dw == g_sw && dh == g_sh,
                     lossless && conv ? hh == orig : -1, lossless ? hh : 0);
        } else if (op == 7) {
            /* CopyPixels misuse on the source */
            UINT st = g_sw * kWicBpp[g_sfi];
            SW_WICRect r;
            r.X = 0; r.Y = 0; r.Width = (INT)g_sw; r.Height = (INT)g_sh;
            if (d == 0) { r.Width = (INT)g_sw + 1; hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, &r, st + 4, (st + 4) * g_sh, g_out); }
            else if (d == 1) hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, NULL, st - 1, st * g_sh, g_out);
            else if (d == 2) hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, NULL, st, st * g_sh - 1, g_out);
            else if (d == 3) { r.Y = -1; hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, &r, st, st * g_sh, g_out); }
            else if (d == 4) hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, NULL, st, st * g_sh, NULL);
            else if (d == 5) { r.Width = 0; hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, &r, st, st * g_sh, g_out); }
            else {
                /* sub-rectangle copy must equal the matching rows of a full copy */
                uint32_t full = 0;
                r.X = (INT)(b % g_sw); r.Y = (INT)(c % g_sh); r.Width = (INT)g_sw - r.X; r.Height = (INT)g_sh - r.Y;
                UINT bpp = kWicBpp[g_sfi], rs = (UINT)r.Width * bpp;
                hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, NULL, st, st * g_sh, g_px);
                if (SUCCEEDED(hr)) {
                    for (UINT row = 0; row < (UINT)r.Height; row++)
                        full = fnv_acc(row ? full : 2166136261u, g_px + (row + (UINT)r.Y) * st + (UINT)r.X * bpp, rs);
                    hr = VCALL(g_wsrc, 7, PFN_WicCopy)(g_wsrc, &r, rs, rs * (UINT)r.Height, g_out);
                }
                snprintf(ex, sizeof(ex), "sub=%d,%d:eq=%d", r.X, r.Y, SUCCEEDED(hr) ? fnv(g_out, (size_t)rs * (UINT)r.Height) == full : -1);
            }
            snprintf(val, sizeof(val), "misuse:%u", d);
        } else if (op == 8) {
            /* invalid factory/component arguments */
            void *o = NULL;
            if (d == 0 || d == 1) {
                IStream *stm = NULL;
                LARGE_INTEGER zero;
                ULONG wr = 0, n = 8 + b * 3;
                zero.QuadPart = 0;
                fill_bytes(g_out, n, pseed);
                if (d == 1) { g_out[0] = 0x89; g_out[1] = 'P'; g_out[2] = 'N'; g_out[3] = 'G'; } /* truncated PNG */
                hr = g_pCSOH(NULL, TRUE, &stm);
                if (stm) {
                    stm->lpVtbl->Write(stm, g_out, n, &wr);
                    stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    hr = VCALL(g_wic, 4, PFN_WicDecStm)(g_wic, stm, NULL, 0, &o);
                    stm->lpVtbl->Release(stm);
                }
            } else if (d == 2) {
                hr = VCALL(g_wic, 8, PFN_WicCreateEnc)(g_wic, &kWicCont[3], NULL, &o);
            } else if (d == 3) {
                hr = VCALL(g_wic, 11, PFN_WicCreate)(g_wic, &o);
                if (o) hr = VCALL(o, 8, PFN_WicScaleInit)(o, NULL, 4, 4, 0);
            } else if (d == 4) {
                hr = VCALL(g_wic, 10, PFN_WicCreate)(g_wic, &o);
                if (o) hr = VCALL(o, 8, PFN_WicConvInit)(o, NULL, &kWicFmt[0], 0, NULL, 0.0, 0);
            } else if (d == 5) {
                hr = VCALL(g_wic, 13, PFN_WicCreate)(g_wic, &o);
                if (o) hr = VCALL(o, 8, PFN_WicFlipInit)(o, NULL, 0);
            } else if (d == 6) {
                hr = VCALL(g_wic, 20, PFN_WicFromMem)(g_wic, 4, 4, &kWicFmt[0], 16, 64, NULL, &o);
            } else {
                hr = VCALL(g_wic, 20, PFN_WicFromMem)(g_wic, 4, 4, &kWicFmt[0], 16, 64, g_px, NULL);
            }
            com_rel(o);
            snprintf(val, sizeof(val), "invalid:%u", d);
        } else {
            /* CreateBitmapFromSource copy (cache options) must equal the source */
            static const DWORD kCache[3] = { 0 /* NoCache */, 1 /* OnDemand */, 2 /* OnLoad */ };
            void *nb = NULL;
            uint32_t orig = 0;
            UINT ow, oh;
            int of;
            hr = VCALL(g_wic, 18, PFN_WicFromSrc)(g_wic, g_wsrc, kCache[a % 3], &nb);
            if (nb) wic_hash(nb, &dw, &dh, &fi, &hh);
            wic_hash(g_wsrc, &ow, &oh, &of, &orig);
            com_rel(nb);
            snprintf(val, sizeof(val), "fromsrc:%lu", (unsigned long)kCache[a % 3]);
            snprintf(ex, sizeof(ex), "sz=%ux%u:f=%d:eq=%d", dw, dh, fi, nb ? hh == orig : -1);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    com_rel(g_wsrc);
    com_rel(g_wic);
    g_wsrc = g_wic = NULL;
}

/* =========================================================================
 * DOMAIN 2: Direct2D geometry (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
typedef struct { float x, y; } SW_D2D_PT;
typedef struct { float l, t, r, b; } SW_D2D_RECT;
typedef struct { SW_D2D_RECT rect; float rx, ry; } SW_D2D_RRECT;
typedef struct { SW_D2D_PT pt; float rx, ry; } SW_D2D_ELL;
typedef struct { SW_D2D_PT p1, p2, p3; } SW_D2D_BEZ;
typedef struct { float _11, _12, _21, _22, _31, _32; } SW_D2D_MAT;

typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateGeo)(void *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateGroup)(void *, UINT32, void **, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateXf)(void *, void *, const SW_D2D_MAT *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreatePath)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DBounds)(void *, const SW_D2D_MAT *, SW_D2D_RECT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DStrokeHit)(void *, SW_D2D_PT, float, void *, const SW_D2D_MAT *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DFillHit)(void *, SW_D2D_PT, const SW_D2D_MAT *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCompare)(void *, void *, const SW_D2D_MAT *, float, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCombine)(void *, void *, UINT32, const SW_D2D_MAT *, float, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMeasure)(void *, const SW_D2D_MAT *, float, float *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DOpen)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCount)(void *, UINT32 *);
typedef void    (STDMETHODCALLTYPE *PFN_SinkBegin)(void *, SW_D2D_PT, UINT32);
typedef void    (STDMETHODCALLTYPE *PFN_SinkLine)(void *, SW_D2D_PT);
typedef void    (STDMETHODCALLTYPE *PFN_SinkBez)(void *, const SW_D2D_BEZ *);
typedef void    (STDMETHODCALLTYPE *PFN_SinkEnd)(void *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SinkClose)(void *);

static SW_D2D_PT d2pt(float x, float y) { SW_D2D_PT p; p.x = x; p.y = y; return p; }

static void *g_d2f, *g_geo[4];
static int g_leaves[4];

/* 1 = inside, 0 = outside, 2 = too close to the edge to be implementation-independent */
static int d2d_stable_hit(void *g, int stroke, float w, float x, float y, HRESULT *phr)
{
    static const float kOff[5][2] = { { 0, 0 }, { 0.75f, 0 }, { -0.75f, 0 }, { 0, 0.75f }, { 0, -0.75f } };
    int res = -1;
    for (int i = 0; i < 5; i++) {
        BOOL c = FALSE;
        SW_D2D_PT p = d2pt(x + kOff[i][0], y + kOff[i][1]);
        HRESULT hr = stroke ? VCALL(g, 6, PFN_D2DStrokeHit)(g, p, w, NULL, NULL, 0.01f, &c)
                            : VCALL(g, 7, PFN_D2DFillHit)(g, p, NULL, 0.01f, &c);
        if (i == 0) *phr = hr;
        if (FAILED(hr)) return -1;
        if (i == 0) res = c != 0;
        else if ((c != 0) != res) return 2;
    }
    return res;
}

static void d2d_set(uint32_t sl, void *g, int leaves)
{
    com_rel(g_geo[sl]);
    g_geo[sl] = g;
    g_leaves[sl] = leaves;
}

static void fuzz_d2d_geom(void)
{
    typedef HRESULT (WINAPI *PFN_D2DCreateFactory)(UINT, const GUID *, const void *, void **);
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    PFN_D2DCreateFactory pCreate = (PFN_D2DCreateFactory)gp(hd2d, "D2D1CreateFactory");
    HRESULT hf = pCreate ? pCreate(0 /* SINGLE_THREADED */, &SW_IID_D2D1Factory, NULL, &g_d2f) : E_NOINTERFACE;
    for (int i = 0; g_d2f && i < 4; i++) {
        SW_D2D_RECT r = { (float)(i * 8), 0.0f, (float)(i * 8 + 24), 16.0f };
        VCALL(g_d2f, 5, PFN_D2DCreateGeo)(g_d2f, &r, &g_geo[i]);
        g_leaves[i] = 1;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.d2d_geom.%03d", step);
        reseed(0x4432443637474D54ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t sl = rng_u32(4);
        uint32_t s2 = rng_u32(4);
        uint32_t x = rng_u32(40);
        uint32_t y = rng_u32(40);
        uint32_t w = 2 + rng_u32(40);
        uint32_t h = 2 + rng_u32(40);
        uint32_t m = rng_u32(8);
        uint32_t px = rng_u32(160);
        uint32_t py = rng_u32(160);
        if (!g_d2f || !g_geo[0] || !g_geo[1] || !g_geo[2] || !g_geo[3]) { hr_str(e, sizeof(e), hf); emit(k, "noapi", e, "-"); continue; }
        HRESULT hr = S_OK;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            uint32_t kind = m % 4;
            void *ng = NULL;
            if (kind == 0) {
                SW_D2D_RECT r = { (float)x, (float)y, (float)(x + w), (float)(y + h) };
                hr = VCALL(g_d2f, 5, PFN_D2DCreateGeo)(g_d2f, &r, &ng);
            } else if (kind == 1) {
                SW_D2D_RRECT r = { { (float)x, (float)y, (float)(x + w), (float)(y + h) }, (float)(m * 2), (float)m };
                hr = VCALL(g_d2f, 6, PFN_D2DCreateGeo)(g_d2f, &r, &ng);
            } else if (kind == 2) {
                SW_D2D_ELL el = { { (float)(x + 20), (float)(y + 20) }, (float)(w / 2 + 1), (float)(h / 2 + 1) };
                hr = VCALL(g_d2f, 7, PFN_D2DCreateGeo)(g_d2f, &el, &ng);
            } else {
                SW_D2D_RECT r = { (float)(x + w), (float)(y + h), (float)x, (float)y }; /* inverted */
                hr = VCALL(g_d2f, 5, PFN_D2DCreateGeo)(g_d2f, &r, &ng);
            }
            float area = 0.0f;
            HRESULT ha = ng ? VCALL(ng, 13, PFN_D2DMeasure)(ng, NULL, 0.25f, &area) : E_FAIL;
            if (ng) d2d_set(sl, ng, 1);
            snprintf(val, sizeof(val), "prim:%u:%u:%u,%u,%u,%u", sl, kind, x, y, w, h);
            snprintf(ex, sizeof(ex), "area=%08lX/%ld", (unsigned long)ha, qd(area, 1.0));
        } else if (op == 1) {
            /* triangle + optional cubic figure; m == 7 ends a figure that was never begun */
            void *pg = NULL, *sink = NULL;
            UINT32 figs = 0, segs = 0;
            float area = 0.0f, len = 0.0f;
            HRESULT ha = E_FAIL, hl = E_FAIL;
            hr = VCALL(g_d2f, 10, PFN_D2DCreatePath)(g_d2f, &pg);
            if (pg) hr = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink);
            if (sink) {
                if (m == 7) VCALL(sink, 8, PFN_SinkEnd)(sink, 1);
                VCALL(sink, 5, PFN_SinkBegin)(sink, d2pt((float)x, (float)y), 0 /* FILLED */);
                VCALL(sink, 10, PFN_SinkLine)(sink, d2pt((float)(x + w), (float)y));
                VCALL(sink, 10, PFN_SinkLine)(sink, d2pt((float)x, (float)(y + h)));
                VCALL(sink, 8, PFN_SinkEnd)(sink, 1 /* CLOSED */);
                if (m & 1) {
                    SW_D2D_BEZ bz = { { 80.0f, 40.0f + (float)m }, { 100.0f, 40.0f + (float)m }, { 100.0f, 60.0f } };
                    VCALL(sink, 5, PFN_SinkBegin)(sink, d2pt(80.0f, 60.0f), 0);
                    VCALL(sink, 11, PFN_SinkBez)(sink, &bz);
                    VCALL(sink, 8, PFN_SinkEnd)(sink, (m & 2) ? 0 /* OPEN */ : 1);
                }
                hr = VCALL(sink, 9, PFN_SinkClose)(sink);
                com_rel(sink);
                VCALL(pg, 19, PFN_D2DCount)(pg, &segs);
                VCALL(pg, 20, PFN_D2DCount)(pg, &figs);
                ha = VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
                hl = VCALL(pg, 14, PFN_D2DMeasure)(pg, NULL, 0.01f, &len);
            }
            if (pg && SUCCEEDED(hr)) d2d_set(sl, pg, 1); else com_rel(pg);
            snprintf(val, sizeof(val), "path:%u:%u,%u,%u,%u:%u", sl, x, y, w, h, m);
            snprintf(ex, sizeof(ex), "segs=%u:figs=%u:area=%08lX/%ld:len=%08lX/%ld", segs, figs, (unsigned long)ha, qd(area, 0.1),
                     (unsigned long)hl, qd(len, 0.1));
        } else if (op == 2) {
            void *pair[2];
            void *ng = NULL;
            int lv = g_leaves[sl] + g_leaves[s2];
            float area = 0.0f;
            pair[0] = g_geo[sl]; pair[1] = g_geo[s2];
            hr = lv <= 8 ? VCALL(g_d2f, 8, PFN_D2DCreateGroup)(g_d2f, m & 1, pair, 2, &ng) : S_FALSE;
            if (ng) { VCALL(ng, 13, PFN_D2DMeasure)(ng, NULL, 0.01f, &area); d2d_set(sl, ng, lv); }
            snprintf(val, sizeof(val), "group:%u:%u:%u", sl, s2, m & 1);
            snprintf(ex, sizeof(ex), "area=%ld", qd(area, 0.1));
        } else if (op == 3) {
            SW_D2D_MAT mt = { (float)(1 + m % 3), 0.0f, 0.0f, (float)(1 + m / 3), (float)x - 20.0f, (float)y - 20.0f };
            void *ng = NULL;
            SW_D2D_RECT b;
            memset(&b, 0, sizeof(b));
            if (m == 7) { mt._12 = 1.0f; mt._21 = -1.0f; mt._11 = mt._22 = 0.0f; } /* 90 degree rotation */
            hr = VCALL(g_d2f, 9, PFN_D2DCreateXf)(g_d2f, g_geo[s2], &mt, &ng);
            if (ng) { VCALL(ng, 4, PFN_D2DBounds)(ng, NULL, &b); d2d_set(sl, ng, g_leaves[s2]); }
            snprintf(val, sizeof(val), "xform:%u<%u:%u:%u,%u", sl, s2, m, x, y);
            snprintf(ex, sizeof(ex), "b=%ld,%ld,%ld,%ld", qd(b.l, 1.0), qd(b.t, 1.0), qd(b.r, 1.0), qd(b.b, 1.0));
        } else if (op == 4 || op == 5) {
            int r = d2d_stable_hit(g_geo[sl], op == 5, (float)(1 + m), (float)px * 0.5f - 10.0f, (float)py * 0.5f - 10.0f, &hr);
            snprintf(val, sizeof(val), "%s:%u:%u,%u:%u:%d", op == 5 ? "stroke" : "fill", sl, px, py, 1 + m, r);
        } else if (op == 6) {
            SW_D2D_MAT mt = { 2.0f, 0.0f, 0.0f, 1.0f, 3.0f, -7.0f };
            SW_D2D_RECT b1, b2;
            float area = 0.0f, len = 0.0f;
            memset(&b1, 0, sizeof(b1)); memset(&b2, 0, sizeof(b2));
            hr = VCALL(g_geo[sl], 4, PFN_D2DBounds)(g_geo[sl], NULL, &b1);
            HRESULT h2 = VCALL(g_geo[sl], 4, PFN_D2DBounds)(g_geo[sl], &mt, &b2);
            HRESULT h3 = VCALL(g_geo[sl], 13, PFN_D2DMeasure)(g_geo[sl], NULL, 0.01f, &area);
            HRESULT h4 = VCALL(g_geo[sl], 14, PFN_D2DMeasure)(g_geo[sl], NULL, 0.01f, &len);
            snprintf(val, sizeof(val), "measure:%u:%ld,%ld,%ld,%ld", sl, qd(b1.l, 1.0), qd(b1.t, 1.0), qd(b1.r, 1.0), qd(b1.b, 1.0));
            snprintf(ex, sizeof(ex), "hr=%lX,%lX,%lX:xb=%ld,%ld,%ld,%ld:area=%ld:len=%ld", (unsigned long)h2, (unsigned long)h3,
                     (unsigned long)h4, qd(b2.l, 1.0), qd(b2.t, 1.0), qd(b2.r, 1.0), qd(b2.b, 1.0), qd(area, 0.1), qd(len, 0.1));
        } else if (op == 7) {
            UINT32 rel = 99;
            hr = VCALL(g_geo[sl], 8, PFN_D2DCompare)(g_geo[sl], g_geo[s2], NULL, 0.01f, &rel);
            snprintf(val, sizeof(val), "compare:%u:%u:%u", sl, s2, rel);
        } else if (op == 8) {
            /* CombineWithGeometry into a fresh path; mode 4+ is invalid */
            void *pg = NULL, *sink = NULL;
            UINT32 figs = 0, mode = m % 5;
            float area = 0.0f;
            HRESULT hc = E_FAIL, ha = E_FAIL;
            SW_D2D_RECT b;
            memset(&b, 0, sizeof(b));
            hr = VCALL(g_d2f, 10, PFN_D2DCreatePath)(g_d2f, &pg);
            if (pg) hr = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink);
            if (sink) {
                hr = VCALL(g_geo[sl], 11, PFN_D2DCombine)(g_geo[sl], g_geo[s2], mode, NULL, 0.01f, sink);
                hc = VCALL(sink, 9, PFN_SinkClose)(sink);
                com_rel(sink);
                VCALL(pg, 20, PFN_D2DCount)(pg, &figs);
                ha = VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
                VCALL(pg, 4, PFN_D2DBounds)(pg, NULL, &b);
            }
            com_rel(pg);
            snprintf(val, sizeof(val), "combine:%u:%u:%u", sl, s2, mode);
            snprintf(ex, sizeof(ex), "close=%08lX:nonempty=%d:area=%08lX/%ld:b=%ld,%ld,%ld,%ld", (unsigned long)hc, figs > 0,
                     (unsigned long)ha, qd(area, 0.1), figs ? qd(b.l, 1.0) : 0, figs ? qd(b.t, 1.0) : 0,
                     figs ? qd(b.r, 1.0) : 0, figs ? qd(b.b, 1.0) : 0);
        } else {
            /* path-geometry state machine misuse */
            void *pg = NULL, *sink = NULL, *sink2 = NULL;
            UINT32 cnt = 77;
            float area = 0.0f;
            HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL;
            hr = VCALL(g_d2f, 10, PFN_D2DCreatePath)(g_d2f, &pg);
            if (pg) {
                h1 = VCALL(pg, 20, PFN_D2DCount)(pg, &cnt);
                hr = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink);
                h2 = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink2);
                com_rel(sink2); sink2 = NULL;
                h3 = VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
                if (sink) {
                    if (m & 1) {
                        VCALL(sink, 5, PFN_SinkBegin)(sink, d2pt(0.0f, 0.0f), 0);
                        VCALL(sink, 10, PFN_SinkLine)(sink, d2pt((float)w, 0.0f));
                        if (m & 2) VCALL(sink, 8, PFN_SinkEnd)(sink, 0);   /* else: Close inside a figure */
                    }
                    h4 = VCALL(sink, 9, PFN_SinkClose)(sink);
                    h5 = VCALL(sink, 9, PFN_SinkClose)(sink);
                    com_rel(sink);
                }
                HRESULT h6 = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink2);
                com_rel(sink2);
                snprintf(ex, sizeof(ex), "cnt0=%08lX:open2=%08lX:area_open=%08lX:close=%08lX:close2=%08lX:reopen=%08lX",
                         (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4, (unsigned long)h5,
                         (unsigned long)h6);
            }
            com_rel(pg);
            snprintf(val, sizeof(val), "pathstate:%u", m & 3);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    for (int i = 0; i < 4; i++) { com_rel(g_geo[i]); g_geo[i] = NULL; }
    com_rel(g_d2f);
    g_d2f = NULL;
}

/* =========================================================================
 * DOMAIN 3: Uniscribe itemisation, layout and breaking (200 steps)
 * ========================================================================= */
static const WCHAR *const kUsp[8] = {
    L"Hello world 123",
    L"\x05E9\x05DC\x05D5\x05DD \x05E2\x05D5\x05DC\x05DD",
    L"\x0645\x0631\x062D\x0628\x0627 123",
    L"abc \x05D0\x05D1\x05D2 def \x0627\x0644\x0639 456",
    L"12.5% \x0661\x0662\x0663 (x)",
    L"a\tb\r\nc d-e",
    L"x\x0301y \x200F!? \x05D0.",
    L"\x0627\x0644\x0633\x0644\x0627\x0645 \x05E9\x05DC\x05D5\x05DD abc",
};

typedef HRESULT (WINAPI *PFN_ScriptItemize)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
typedef HRESULT (WINAPI *PFN_ScriptItemizeOT)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *,
                                              OPENTYPE_TAG *, int *);
typedef HRESULT (WINAPI *PFN_ScriptLayout)(int, const BYTE *, int *, int *);
typedef HRESULT (WINAPI *PFN_ScriptBreak)(const WCHAR *, int, const SCRIPT_ANALYSIS *, SCRIPT_LOGATTR *);
typedef HRESULT (WINAPI *PFN_ScriptGetProperties)(const SCRIPT_PROPERTIES ***, int *);
typedef HRESULT (WINAPI *PFN_ScriptIsComplex)(const WCHAR *, int, DWORD);
typedef HRESULT (WINAPI *PFN_ScriptStringAnalyse)(HDC, const void *, int, int, int, DWORD, int, SCRIPT_CONTROL *, SCRIPT_STATE *,
                                                  const int *, SCRIPT_TABDEF *, const BYTE *, SCRIPT_STRING_ANALYSIS *);
typedef HRESULT (WINAPI *PFN_ScriptStringOut)(SCRIPT_STRING_ANALYSIS, int, int, UINT, const RECT *, int, int, BOOL);
typedef HRESULT (WINAPI *PFN_ScriptStringFree)(SCRIPT_STRING_ANALYSIS *);
typedef const int *(WINAPI *PFN_ScriptString_pcOutChars)(SCRIPT_STRING_ANALYSIS);
typedef const SCRIPT_LOGATTR *(WINAPI *PFN_ScriptString_pLogAttr)(SCRIPT_STRING_ANALYSIS);
typedef const SIZE *(WINAPI *PFN_ScriptString_pSize)(SCRIPT_STRING_ANALYSIS);

/* "pos.level.rtl," per item for the first few items, then a hash of all of them */
static void usp_items_str(char *o, size_t n, const SCRIPT_ITEM *it, int cnt)
{
    uint32_t hsh = 2166136261u;
    size_t l = 0;
    o[0] = 0;
    for (int i = 0; i <= cnt && i < 66; i++) {
        int pos = it[i].iCharPos, lvl = (int)it[i].a.s.uBidiLevel, rtl = (int)it[i].a.fRTL;
        hsh = fnv_acc(fnv_acc(fnv_acc(hsh, &pos, sizeof(pos)), &lvl, sizeof(lvl)), &rtl, sizeof(rtl));
        if (i < 8 && l + 16 < n) l += (size_t)snprintf(o + l, n - l, "%d.%d.%d,", pos, i < cnt ? lvl : 0, i < cnt ? rtl : 0);
    }
    if (l + 12 < n) snprintf(o + l, n - l, "h%08X", hsh);
}

static void fuzz_usp_script(void)
{
    HMODULE m = LoadLibraryA("usp10.dll");
    PFN_ScriptItemize pItem = (PFN_ScriptItemize)gp(m, "ScriptItemize");
    PFN_ScriptItemizeOT pItemOT = (PFN_ScriptItemizeOT)gp(m, "ScriptItemizeOpenType");
    PFN_ScriptLayout pLayout = (PFN_ScriptLayout)gp(m, "ScriptLayout");
    PFN_ScriptBreak pBreak = (PFN_ScriptBreak)gp(m, "ScriptBreak");
    PFN_ScriptGetProperties pProps = (PFN_ScriptGetProperties)gp(m, "ScriptGetProperties");
    PFN_ScriptIsComplex pCplx = (PFN_ScriptIsComplex)gp(m, "ScriptIsComplex");
    PFN_ScriptStringAnalyse pSSA = (PFN_ScriptStringAnalyse)gp(m, "ScriptStringAnalyse");
    PFN_ScriptStringOut pSSO = (PFN_ScriptStringOut)gp(m, "ScriptStringOut");
    PFN_ScriptStringFree pSSF = (PFN_ScriptStringFree)gp(m, "ScriptStringFree");
    PFN_ScriptString_pcOutChars pOutCh = (PFN_ScriptString_pcOutChars)gp(m, "ScriptString_pcOutChars");
    PFN_ScriptString_pLogAttr pLA = (PFN_ScriptString_pLogAttr)gp(m, "ScriptString_pLogAttr");
    PFN_ScriptString_pSize pSz = (PFN_ScriptString_pSize)gp(m, "ScriptString_pSize");

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.usp_script.%03d", step);
        reseed(0x5553503637534352ULL, step);
        STEP_TRY
        static const int kMax[6] = { 0, 1, 2, 3, 16, 64 };
        uint32_t op = rng_u32(8);
        uint32_t ti = rng_u32(8);
        uint32_t mx = rng_u32(6);
        uint32_t rtl = rng_u32(2);
        uint32_t fl = rng_u32(5);
        uint32_t cut = rng_u32(4);
        uint32_t nlv = 1 + rng_u32(12);
        BYTE lv[12];
        for (int i = 0; i < 12; i++) lv[i] = (BYTE)rng_u32(4);
        int have = op == 0 ? pItem != NULL : op == 1 ? pItemOT != NULL : op == 2 ? pLayout != NULL
                 : op == 3 ? pItem && pBreak : op == 4 ? pItem && pProps : op == 5 ? pCplx != NULL
                 : op == 6 ? pSSA && pSSF && pOutCh && pLA : pSSO && pSSF && pOutCh && pSz;
        if (!have) { emit(k, "noapi", "0", "-"); continue; }
        const WCHAR *t = kUsp[ti];
        int n = (int)wcslen(t);
        int len = cut == 0 ? 0 : cut == 1 ? n / 2 : n;
        SCRIPT_ITEM it[67];
        OPENTYPE_TAG tags[67];
        SCRIPT_CONTROL ctl;
        SCRIPT_STATE st;
        int cnt = -1;
        HRESULT hr = S_OK;
        memset(it, 0, sizeof(it)); memset(tags, 0, sizeof(tags));
        memset(&ctl, 0, sizeof(ctl)); memset(&st, 0, sizeof(st));
        st.uBidiLevel = (WORD)rtl;
        if (fl == 1) ctl.fMergeNeutralItems = 1;
        if (fl == 2) st.fDigitSubstitute = 1;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            hr = pItem(fl == 4 ? NULL : t, len, kMax[mx], fl == 3 ? NULL : &ctl, fl == 3 ? NULL : &st, it, &cnt);
            if (SUCCEEDED(hr)) usp_items_str(ex, sizeof(ex), it, cnt);
            snprintf(val, sizeof(val), "itemize:%u:%d:%d:%u:%u=%d", ti, len, kMax[mx], rtl, fl, cnt);
        } else if (op == 1) {
            hr = pItemOT(t, len, kMax[mx], &ctl, &st, it, fl == 4 ? NULL : tags, &cnt);
            if (SUCCEEDED(hr)) {
                char is[120];
                uint32_t th = 2166136261u;
                for (int i = 0; i < cnt && i < 66; i++) th = fnv_acc(th, &tags[i], sizeof(tags[i]));
                usp_items_str(is, sizeof(is), it, cnt);
                snprintf(ex, sizeof(ex), "tags=%08X:%s", th, is);
            }
            snprintf(val, sizeof(val), "itemize_ot:%u:%d:%d:%u:%u=%d", ti, len, kMax[mx], rtl, fl, cnt);
        } else if (op == 2) {
            int v2l[12], l2v[12];
            char vs[16], ls[16];
            memset(v2l, 0xFF, sizeof(v2l)); memset(l2v, 0xFF, sizeof(l2v));
            hr = pLayout(cut == 0 ? 0 : (int)nlv, fl == 0 ? NULL : lv, fl == 1 ? NULL : v2l, fl == 2 ? NULL : l2v);
            for (uint32_t i = 0; i < nlv; i++) {
                vs[i] = v2l[i] >= 0 && v2l[i] < 12 ? (char)('a' + v2l[i]) : '-';
                ls[i] = l2v[i] >= 0 && l2v[i] < 12 ? (char)('a' + l2v[i]) : '-';
            }
            vs[nlv] = ls[nlv] = 0;
            for (uint32_t i = 0; i < nlv; i++) val[i] = (char)('0' + lv[i]);
            val[nlv] = 0;
            {
                size_t l = strlen(val);
                snprintf(val + l, sizeof(val) - l, ":layout:%d:%u", cut == 0 ? 0 : (int)nlv, fl);
            }
            snprintf(ex, sizeof(ex), "v2l=%s:l2v=%s", vs, ls);
        } else if (op == 3) {
            SCRIPT_LOGATTR la[64];
            char bits[40];
            memset(la, 0, sizeof(la));
            hr = pItem(t, n, 64, NULL, &st, it, &cnt);
            HRESULT hb = S_OK;
            if (SUCCEEDED(hr)) {
                for (int i = 0; i < cnt && SUCCEEDED(hb); i++) {
                    int p0 = it[i].iCharPos, p1 = it[i + 1].iCharPos;
                    hb = pBreak(t + p0, fl == 1 ? 0 : p1 - p0, &it[i].a, fl == 0 ? NULL : la + p0);
                }
                if (fl == 4) hb = pBreak(t, n, NULL, la); /* NULL analysis */
            }
            for (int i = 0; i < n && i < 32; i++)
                bits[i] = (char)('0' + (la[i].fSoftBreak | la[i].fWhiteSpace << 1 | la[i].fCharStop << 2));
            bits[n < 32 ? n : 32] = 0;
            {
                uint32_t wh = 2166136261u;
                for (int i = 0; i < n; i++) {
                    BYTE fb = (BYTE)(la[i].fSoftBreak | la[i].fWhiteSpace << 1 | la[i].fCharStop << 2 | la[i].fWordStop << 3 |
                                     la[i].fInvalid << 4);
                    wh = fnv_acc(wh, &fb, 1);
                }
                snprintf(ex, sizeof(ex), "brk=%08lX:%s:h=%08X", (unsigned long)hb, bits, wh);
            }
            snprintf(val, sizeof(val), "break:%u:%u:%u=%d", ti, rtl, fl, cnt);
        } else if (op == 4) {
            const SCRIPT_PROPERTIES **sp = NULL;
            int ns = 0;
            hr = fl == 0 ? pProps(NULL, NULL) : pProps(&sp, &ns);
            if (SUCCEEDED(hr) && fl != 0 && sp) {
                HRESULT hi = pItem(t, n, 64, NULL, &st, it, &cnt);
                size_t l = 0;
                l += (size_t)snprintf(ex, sizeof(ex), "items=%08lX:", (unsigned long)hi);
                for (int i = 0; SUCCEEDED(hi) && i < cnt && i < 10 && l + 20 < sizeof(ex); i++) {
                    int es = (int)it[i].a.eScript;
                    if (es >= ns) { l += (size_t)snprintf(ex + l, sizeof(ex) - l, "oob,"); continue; }
                    const SCRIPT_PROPERTIES *p = sp[es];
                    l += (size_t)snprintf(ex + l, sizeof(ex) - l, "%d%d%d%d%d%d,", (int)p->fNumeric, (int)p->fComplex,
                                          (int)p->fNeedsWordBreaking, (int)p->fNeedsCaretInfo, (int)p->fControl,
                                          (int)p->fPrivateUseArea);
                }
            }
            snprintf(val, sizeof(val), "props:%u:%u:any=%d", ti, fl, ns > 0);
        } else if (op == 5) {
            static const DWORD kSic[5] = { SIC_COMPLEX, SIC_COMPLEX | SIC_ASCIIDIGIT, SIC_COMPLEX | SIC_NEUTRAL, 0,
                                           SIC_ASCIIDIGIT | SIC_NEUTRAL };
            hr = pCplx(t, len, kSic[fl]);
            snprintf(val, sizeof(val), "complex:%u:%d:%lX", ti, len, (unsigned long)kSic[fl]);
        } else if (op == 6) {
            /* ScriptStringAnalyse without a DC: only the no-glyph path may succeed */
            static const DWORD kSsa[5] = { SSA_BREAK, SSA_GLYPHS, SSA_BREAK | SSA_RTL, SSA_BREAK | SSA_LINK, SSA_FALLBACK };
            SCRIPT_STRING_ANALYSIS ssa = NULL;
            hr = pSSA(NULL, cut == 3 && rtl ? NULL : t, len, mx == 1 ? 0 : len * 3 / 2 + 16, -1 /* Unicode */, kSsa[fl], 0, NULL, NULL, NULL, NULL, NULL,
                      mx == 0 ? NULL : &ssa);
            if (SUCCEEDED(hr) && ssa) {
                const int *oc = pOutCh(ssa);
                const SCRIPT_LOGATTR *la = pLA(ssa);
                uint32_t lh = 0;
                int nc = oc ? *oc : -1;
                if (la && nc > 0 && nc <= 64) lh = fnv(la, (size_t)nc * sizeof(*la));
                snprintf(ex, sizeof(ex), "out=%d:la=%08X", nc, lh);
                pSSF(&ssa);
            }
            snprintf(val, sizeof(val), "ssa:%u:%d:%lX:%d", ti, len, (unsigned long)kSsa[fl], mx != 0);
        } else {
            /* string-analysis entry points on a NULL analysis */
            SCRIPT_STRING_ANALYSIS ssa = NULL;
            RECT rc = { 0, 0, 10, 10 };
            hr = pSSO(NULL, 0, 0, fl == 0 ? 0 : ETO_CLIPPED, fl == 0 ? NULL : &rc, 0, 0, FALSE);
            HRESULT h2 = pSSF(&ssa);
            HRESULT h3 = pSSF(NULL);
            snprintf(ex, sizeof(ex), "free_null=%08lX:free_pnull=%08lX:out=%d:size=%d", (unsigned long)h2, (unsigned long)h3,
                     pOutCh(NULL) != NULL, pSz(NULL) != NULL);
            snprintf(val, sizeof(val), "ssout:%u", fl == 0);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 4: crypt32 memory certificate store (200 steps)
 * ========================================================================= */
typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
typedef BOOL (WINAPI *PFN_CertCloseStore)(HCERTSTORE, DWORD);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertCreateCtx)(DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *PFN_CertFreeCtx)(PCCERT_CONTEXT);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertDupCtx)(PCCERT_CONTEXT);
typedef BOOL (WINAPI *PFN_CertAddCtx)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT *);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertFind)(HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertEnum)(HCERTSTORE, PCCERT_CONTEXT);
typedef BOOL (WINAPI *PFN_CertDelete)(PCCERT_CONTEXT);
typedef BOOL (WINAPI *PFN_CertSetProp)(PCCERT_CONTEXT, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *PFN_CertGetProp)(PCCERT_CONTEXT, DWORD, void *, DWORD *);
typedef BOOL (WINAPI *PFN_CertSaveStore)(HCERTSTORE, DWORD, DWORD, DWORD, void *, DWORD);

static struct {
    PFN_CertOpenStore open; PFN_CertCloseStore close; PFN_CertCreateCtx create; PFN_CertFreeCtx free_; PFN_CertDupCtx dup;
    PFN_CertAddCtx add; PFN_CertFind find; PFN_CertEnum enum_; PFN_CertDelete del; PFN_CertSetProp setp; PFN_CertGetProp getp;
    PFN_CertSaveStore save;
} C;
static HCERTSTORE g_cs;

#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)

/* DER TLV: tag + definite length + content (content may alias nothing in o). */
static size_t der(BYTE *o, BYTE tag, const BYTE *c, size_t n)
{
    size_t i = 0;
    o[i++] = tag;
    if (n < 0x80) o[i++] = (BYTE)n;
    else if (n < 0x100) { o[i++] = 0x81; o[i++] = (BYTE)n; }
    else { o[i++] = 0x82; o[i++] = (BYTE)(n >> 8); o[i++] = (BYTE)n; }
    memcpy(o + i, c, n);
    return i + n;
}

/* Name ::= SEQUENCE { SET { SEQUENCE { OID CN, UTF8String "TT67-<letter>" } } } */
static size_t cert_name(BYTE *o, uint32_t idx)
{
    static const BYTE kCn[5] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    BYTE s[8] = { 'T', 'T', '6', '7', '-', (BYTE)('A' + idx) }, a[32], b[40], c[48];
    size_t n = 0;
    memcpy(a, kCn, 5);
    n = 5 + der(a + 5, 0x0C, s, 6);
    n = der(b, 0x30, a, n);
    n = der(c, 0x31, b, n);
    return der(o, 0x30, c, n);
}

/* Minimal X.509 (v3 with basicConstraints, or v1): signature bytes are never verified by the store. */
static size_t cert_build(BYTE *out, uint32_t serial, uint32_t subj, uint32_t iss, uint32_t kseed, int v3)
{
    static const BYTE kVer[5] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
    static const BYTE kSigAlg[15] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
    static const BYTE kRsaAlg[15] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
    static const BYTE kValid[32] = { 0x30, 0x1E, 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                     0x17, 0x0D, '3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const BYTE kExt[16] = { 0xA3, 0x0E, 0x30, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x03, 0x30, 0x01, 0x00 };
    static BYTE tbs[600], tmp[600], key[200], sig[40], ser[4];   /* static: inlined under the MinGW setjmp guard */
    size_t n = 0, kn;
    ser[0] = (BYTE)(0x01 | ((serial >> 24) & 0x7F)); ser[1] = (BYTE)(serial >> 16); ser[2] = (BYTE)(serial >> 8); ser[3] = (BYTE)serial;
    if (v3) { memcpy(tbs, kVer, 5); n = 5; }
    n += der(tbs + n, 0x02, ser, 4);
    memcpy(tbs + n, kSigAlg, 15); n += 15;
    n += cert_name(tbs + n, iss);
    memcpy(tbs + n, kValid, 32); n += 32;
    n += cert_name(tbs + n, subj);
    /* SubjectPublicKeyInfo: RSAPublicKey { INTEGER modulus(65 bytes, positive), INTEGER 65537 } */
    {
        BYTE mod[65], rsa[100], bits[110];
        static const BYTE kE[5] = { 0x02, 0x03, 0x01, 0x00, 0x01 };
        mod[0] = 0;
        fill_bytes(mod + 1, 64, kseed);
        mod[1] |= 0x80;
        kn = der(rsa, 0x02, mod, 65);
        memcpy(rsa + kn, kE, 5); kn += 5;
        bits[0] = 0;
        kn = der(bits + 1, 0x30, rsa, kn);
        kn = der(tmp, 0x03, bits, kn + 1);
        memcpy(key, kRsaAlg, 15);
        memcpy(key + 15, tmp, kn);
        n += der(tbs + n, 0x30, key, kn + 15);
    }
    if (v3) { memcpy(tbs + n, kExt, 16); n += 16; }
    n = der(tmp, 0x30, tbs, n);
    memcpy(tmp + n, kSigAlg, 15); n += 15;
    sig[0] = 0;
    fill_bytes(sig + 1, 32, kseed ^ 0x5A5A5A5Au);
    n += der(tmp + n, 0x03, sig, 33);
    return der(out, 0x30, tmp, n);
}

/* number of certificates + order-sensitive hash of their encodings */
static int cs_count(HCERTSTORE s, uint32_t *h)
{
    PCCERT_CONTEXT c = NULL;
    int n = 0;
    *h = 2166136261u;
    while ((c = C.enum_(s, c)) != NULL) { n++; *h = fnv_acc(*h, c->pbCertEncoded, c->cbCertEncoded); }
    return n;
}

/* n-th certificate of the store (caller frees), or NULL */
static PCCERT_CONTEXT cs_nth(int idx)
{
    PCCERT_CONTEXT c = NULL;
    while ((c = C.enum_(g_cs, c)) != NULL) if (idx-- == 0) return c;
    return NULL;
}

static void fuzz_cert_store(void)
{
    HMODULE m = LoadLibraryA("crypt32.dll");
    C.open = (PFN_CertOpenStore)gp(m, "CertOpenStore");
    C.close = (PFN_CertCloseStore)gp(m, "CertCloseStore");
    C.create = (PFN_CertCreateCtx)gp(m, "CertCreateCertificateContext");
    C.free_ = (PFN_CertFreeCtx)gp(m, "CertFreeCertificateContext");
    C.dup = (PFN_CertDupCtx)gp(m, "CertDuplicateCertificateContext");
    C.add = (PFN_CertAddCtx)gp(m, "CertAddCertificateContextToStore");
    C.find = (PFN_CertFind)gp(m, "CertFindCertificateInStore");
    C.enum_ = (PFN_CertEnum)gp(m, "CertEnumCertificatesInStore");
    C.del = (PFN_CertDelete)gp(m, "CertDeleteCertificateFromStore");
    C.setp = (PFN_CertSetProp)gp(m, "CertSetCertificateContextProperty");
    C.getp = (PFN_CertGetProp)gp(m, "CertGetCertificateContextProperty");
    C.save = (PFN_CertSaveStore)gp(m, "CertSaveStore");
    int ok = C.open && C.close && C.create && C.free_ && C.dup && C.add && C.find && C.enum_ && C.del && C.setp && C.getp && C.save;
    static BYTE blob[1024], sbuf[32768];

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.cert_store.%03d", step);
        reseed(0x4345525436375354ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(11);
        uint32_t subj = rng_u32(6);
        uint32_t iss = rng_u32(3);
        uint32_t serial = rng_u32(8) * 0x01010101u;   /* few distinct serials, so duplicates happen */
        uint32_t kseed = rng_u32(4) + 1;
        uint32_t v3 = rng_u32(2);
        uint32_t disp = 1 + rng_u32(4);
        uint32_t pick = rng_u32(32);
        uint32_t sub = rng_u32(6);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (!g_cs) g_cs = C.open(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (!g_cs) { snprintf(e, sizeof(e), "%lu", (unsigned long)GetLastError()); emit(k, "nostore", e, "-"); continue; }
        size_t bl = cert_build(blob, serial, subj, iss, kseed, (int)v3);
        uint32_t h0, h1;
        int n0 = cs_count(g_cs, &h0), n1;
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        SetLastError(0);

        if (op == 0 || op == 1) {
            PCCERT_CONTEXT c = C.create(X509_ASN_ENCODING, blob, (DWORD)bl), out = NULL;
            if (!c) { gle = GetLastError(); r = -1; }
            else if (n0 >= 20) { PCCERT_CONTEXT f = cs_nth(0); r = f ? C.del(f) : -2; gle = GetLastError(); disp = 0; }
            else { r = C.add(g_cs, c, disp, (sub & 1) ? &out : NULL); gle = GetLastError(); }
            if (out) C.free_(out);
            if (c) C.free_(c);
            snprintf(val, sizeof(val), "add:%u:%u:%08X:%u:%u:%lu", subj, iss, serial, kseed, v3, (unsigned long)disp);
            snprintf(ex, sizeof(ex), "len=%u:out=%d", (unsigned)bl, out != NULL);
        } else if (op == 2) {
            /* malformed encodings */
            size_t cut2 = sub == 0 ? bl - 1 : sub == 1 ? 4 : sub == 2 ? 0 : bl;
            if (sub == 3) blob[0] = 0x31;             /* SET instead of SEQUENCE */
            if (sub == 4) blob[1] = 0x85;             /* bogus long-form length */
            PCCERT_CONTEXT c = C.create(sub == 5 ? 0x7 /* unknown encoding */ : X509_ASN_ENCODING, sub == 2 ? NULL : blob, (DWORD)cut2);
            gle = GetLastError();
            r = c != NULL;
            if (c) C.free_(c);
            snprintf(val, sizeof(val), "malformed:%u", sub);
        } else if (op == 3) {
            /* find by SHA1 of a freshly decoded certificate */
            PCCERT_CONTEXT c = C.create(X509_ASN_ENCODING, blob, (DWORD)bl);
            BYTE sha[20];
            DWORD cb = sizeof(sha);
            CRYPT_HASH_BLOB hb;
            if (c && C.getp(c, CERT_HASH_PROP_ID, sha, &cb)) {
                hb.cbData = cb; hb.pbData = sha;
                PCCERT_CONTEXT f = C.find(g_cs, ENC, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
                gle = GetLastError();
                r = f != NULL;
                if (f) { r += f->cbCertEncoded == c->cbCertEncoded && !memcmp(f->pbCertEncoded, c->pbCertEncoded, c->cbCertEncoded); C.free_(f); }
                snprintf(ex, sizeof(ex), "sha=%08X:cb=%lu", fnv(sha, cb), (unsigned long)cb);
            } else r = -1;
            if (c) C.free_(c);
            snprintf(val, sizeof(val), "find_sha1:%u:%u:%08X:%u", subj, iss, serial, kseed);
        } else if (op == 4) {
            /* find by subject/issuer substring: count all matches */
            static const WCHAR *const kStr[4] = { L"TT67-A", L"tt67-c", L"TT67", L"nomatch" };
            DWORD ft = sub & 1 ? CERT_FIND_ISSUER_STR_W : CERT_FIND_SUBJECT_STR_W;
            PCCERT_CONTEXT f = NULL;
            uint32_t fh = 2166136261u;
            while ((f = C.find(g_cs, ENC, 0, ft, kStr[pick & 3], f)) != NULL) { r++; fh = fnv_acc(fh, f->pbCertEncoded, f->cbCertEncoded); }
            gle = GetLastError();
            snprintf(val, sizeof(val), "find_str:%s:%u", sub & 1 ? "iss" : "subj", pick & 3);
            snprintf(ex, sizeof(ex), "h=%08X", fh);
        } else if (op == 5) {
            /* find by issuer + serial (CERT_FIND_SUBJECT_CERT); serial blob is little-endian */
            BYTE name[64], ser[4];
            CERT_INFO ci;
            PCCERT_CONTEXT f = NULL;
            memset(&ci, 0, sizeof(ci));
            ser[3] = (BYTE)(0x01 | ((serial >> 24) & 0x7F)); ser[2] = (BYTE)(serial >> 16); ser[1] = (BYTE)(serial >> 8); ser[0] = (BYTE)serial;
            ci.Issuer.cbData = (DWORD)cert_name(name, iss); ci.Issuer.pbData = name;
            ci.SerialNumber.cbData = 4; ci.SerialNumber.pbData = ser;
            while ((f = C.find(g_cs, ENC, 0, CERT_FIND_SUBJECT_CERT, &ci, f)) != NULL) r++;
            gle = GetLastError();
            snprintf(val, sizeof(val), "find_serial:%u:%08X", iss, serial);
        } else if (op == 6) {
            /* CERT_FIND_ANY walk must agree with plain enumeration; also a NULL-store misuse */
            PCCERT_CONTEXT f = NULL;
            uint32_t fh = 2166136261u;
            while ((f = C.find(g_cs, ENC, 0, CERT_FIND_ANY, NULL, f)) != NULL) { r++; fh = fnv_acc(fh, f->pbCertEncoded, f->cbCertEncoded); }
            gle = GetLastError();
            snprintf(val, sizeof(val), "find_any");
            snprintf(ex, sizeof(ex), "eq=%d", fh == h0 && r == n0);
        } else if (op == 7) {
            /* delete the n-th (through a duplicate, which the delete frees); dup refcount check */
            PCCERT_CONTEXT c = n0 ? cs_nth((int)(pick % (uint32_t)n0)) : NULL;
            if (c) {
                PCCERT_CONTEXT d = C.dup(c);
                r = C.del(d);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "same=%d:orig_len=%u", d == c, (unsigned)c->cbCertEncoded);
                C.free_(c);
            } else r = -1;
            snprintf(val, sizeof(val), "delete:%u", n0 ? pick % (uint32_t)n0 : 0);
        } else if (op == 8) {
            /* properties on the n-th certificate */
            static const WCHAR *const kFn[4] = { L"tt67 friendly", L"", L"\x00C4\x00D6\x00DC name", L"x" };
            PCCERT_CONTEXT c = n0 ? cs_nth((int)(pick % (uint32_t)n0)) : NULL;
            if (!c) { r = -1; snprintf(val, sizeof(val), "prop:none"); }
            else {
                BYTE pb[512];
                DWORD cb = 0, cb2;
                BOOL g1 = FALSE, g2 = FALSE;
                DWORD e1 = 0, e2 = 0;
                uint32_t ph = 0;
                memset(pb, 0, sizeof(pb));
                if (sub < 2) {
                    CRYPT_DATA_BLOB db;
                    db.pbData = (BYTE *)kFn[pick & 3]; db.cbData = (DWORD)(wcslen(kFn[pick & 3]) + 1) * sizeof(WCHAR);
                    r = C.setp(c, CERT_FRIENDLY_NAME_PROP_ID, 0, sub == 1 && (pick & 4) ? NULL : &db);
                    gle = GetLastError();
                    SetLastError(0);
                    g1 = C.getp(c, CERT_FRIENDLY_NAME_PROP_ID, NULL, &cb); e1 = GetLastError();
                    cb2 = 2; SetLastError(0);
                    g2 = C.getp(c, CERT_FRIENDLY_NAME_PROP_ID, pb, &cb2); e2 = GetLastError();
                    cb2 = sizeof(pb);
                    if (C.getp(c, CERT_FRIENDLY_NAME_PROP_ID, pb, &cb2)) ph = fnv(pb, cb2);
                    snprintf(val, sizeof(val), "prop:fname:%u:%d", pick & 3, sub == 1 && (pick & 4));
                } else if (sub < 4) {
                    CRYPT_KEY_PROV_INFO kp, *gk = (CRYPT_KEY_PROV_INFO *)pb;
                    memset(&kp, 0, sizeof(kp));
                    kp.pwszContainerName = (LPWSTR)(pick & 1 ? L"tt67-container" : L"c2");
                    kp.pwszProvName = (LPWSTR)L"Microsoft Software Key Storage Provider";
                    kp.dwProvType = pick & 2 ? 0 : 1;
                    kp.dwKeySpec = AT_SIGNATURE;
                    r = C.setp(c, CERT_KEY_PROV_INFO_PROP_ID, 0, &kp);
                    gle = GetLastError();
                    SetLastError(0);
                    g1 = C.getp(c, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb); e1 = GetLastError();
                    cb2 = sizeof(pb); SetLastError(0);
                    g2 = C.getp(c, CERT_KEY_PROV_INFO_PROP_ID, pb, &cb2); e2 = GetLastError();
                    if (g2) {
                        /* hash the fields, never the embedded pointers */
                        ph = fnv_acc(fnv_ws(gk->pwszContainerName ? gk->pwszContainerName : L"(null)"), &gk->dwProvType, 4);
                        ph = fnv_acc(ph, &gk->dwKeySpec, 4);
                        ph ^= gk->pwszProvName ? fnv_ws(gk->pwszProvName) : 1;
                    }
                    cb = cb != 0;   /* pointer-size dependent: presence only */
                    snprintf(val, sizeof(val), "prop:kpi:%u", pick & 3);
                } else {
                    r = 1;
                    cb2 = 3; SetLastError(0);
                    g1 = C.getp(c, CERT_HASH_PROP_ID, pb, &cb2); e1 = GetLastError(); cb = cb2;
                    cb2 = sizeof(pb); SetLastError(0);
                    g2 = C.getp(c, sub == 4 ? CERT_HASH_PROP_ID : CERT_ARCHIVED_PROP_ID, pb, &cb2); e2 = GetLastError();
                    if (g2) ph = fnv(pb, cb2);
                    snprintf(val, sizeof(val), "prop:%s", sub == 4 ? "sha1" : "archived");
                }
                snprintf(ex, sizeof(ex), "q=%d/%lu/%lu:small=%d/%lu:h=%08X", g1, (unsigned long)cb, (unsigned long)e1, g2,
                         (unsigned long)e2, ph);
                C.free_(c);
            }
        } else if (op == 9) {
            /* serialize the store, reload it from the blob, compare contents */
            CRYPT_DATA_BLOB db;
            HCERTSTORE s2 = NULL;
            uint32_t rh = 0;
            int rn = -1;
            BOOL q, sv;
            db.cbData = 0; db.pbData = NULL;
            q = C.save(g_cs, ENC, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &db, 0);
            DWORD need = db.cbData;
            db.pbData = sbuf;
            if (sub == 0 && need > 1) db.cbData = need - 1;   /* short buffer */
            SetLastError(0);
            sv = need <= sizeof(sbuf) && C.save(g_cs, ENC, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &db, 0);
            gle = GetLastError();
            r = sv;
            if (sv) {
                s2 = C.open(CERT_STORE_PROV_SERIALIZED, ENC, 0, 0, &db);
                if (s2) { rn = cs_count(s2, &rh); C.close(s2, CERT_CLOSE_STORE_CHECK_FLAG); }
            }
            snprintf(val, sizeof(val), "save:%u", sub == 0);
            snprintf(ex, sizeof(ex), "q=%d:sz=%lu:h=%08X:reload=%d:eq=%d", q, (unsigned long)(sv ? db.cbData : 0),
                     sv ? fnv(sbuf, db.cbData) : 0, rn, rn == n0 && rh == h0);
        } else {
            /* CERT_CLOSE_STORE_CHECK_FLAG with and without an outstanding context */
            HCERTSTORE t = C.open(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            PCCERT_CONTEXT c = C.create(X509_ASN_ENCODING, blob, (DWORD)bl), in = NULL;
            BOOL a = t && c && C.add(t, c, CERT_STORE_ADD_ALWAYS, sub & 1 ? &in : NULL);
            if (c) C.free_(c);
            SetLastError(0);
            r = t ? C.close(t, CERT_CLOSE_STORE_CHECK_FLAG) : -1;
            gle = GetLastError();
            if (in) C.free_(in);
            if (sub >= 4) {
                /* close and recreate the main store: every context of ours was freed */
                SetLastError(0);
                BOOL mc = C.close(g_cs, CERT_CLOSE_STORE_CHECK_FLAG);
                snprintf(ex, sizeof(ex), "added=%d:main=%d/%lu", a, mc, (unsigned long)GetLastError());
                g_cs = NULL;
            } else snprintf(ex, sizeof(ex), "added=%d", a);
            snprintf(val, sizeof(val), "close_check:%u", sub & 1);
        }
        n1 = g_cs ? cs_count(g_cs, &h1) : 0;
        if (!g_cs) h1 = 0;
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(ex);
            snprintf(ex + l, sizeof(ex) - l, ":n=%d>%d:h=%08X", n0, n1, h1);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (g_cs) C.close(g_cs, 0);
    g_cs = NULL;
}

/* =========================================================================
 * DOMAIN 5: shell links (IShellLinkW + IPersistStream) and property stores (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_ShellLink = { 0x00021401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID SW_IID_IShellLinkW = { 0x000214F9, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID SW_IID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID SW_IID_IPropertyStore = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };

typedef struct { GUID fmtid; DWORD pid; } SW_PROPKEY;
/* PROPVARIANT overlay: vt + 3 reserved WORDs + payload (16 bytes x86, 24 bytes x64). */
typedef struct {
    USHORT vt, r1, r2, r3;
    union { LONG l; ULONGLONG u64; WCHAR *pwsz; struct { ULONG c; void *p; } ca; } u;
} SW_PV;

typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkGetPath)(void *, WCHAR *, int, void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkGetStr)(void *, WCHAR *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkSetStr)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkGetWord)(void *, WORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkSetWord)(void *, WORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkGetInt)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkSetInt)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkGetIcon)(void *, WCHAR *, int, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LnkSetIcon)(void *, const WCHAR *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsIsDirty)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsLoad)(void *, IStream *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsSave)(void *, IStream *, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsGetCount)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsGetAt)(void *, DWORD, SW_PROPKEY *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsGetValue)(void *, const SW_PROPKEY *, SW_PV *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsSetValue)(void *, const SW_PROPKEY *, const SW_PV *);
typedef HRESULT (WINAPI *PFN_PSCreateMem)(const GUID *, void **);
typedef HRESULT (WINAPI *PFN_PSKeyFromName)(const WCHAR *, SW_PROPKEY *);
typedef HRESULT (WINAPI *PFN_PSNameFromKey)(const SW_PROPKEY *, WCHAR **);
typedef HRESULT (WINAPI *PFN_PVToInt32)(const SW_PV *, LONG *);
typedef HRESULT (WINAPI *PFN_PVToString)(const SW_PV *, WCHAR *, UINT);

static const WCHAR *const kLnkPath[6] = { L"C:\\tt67\\app.exe", L"C:\\tt67\\sub dir\\tool.com", L"C:\\tt67\\none",
                                          L"", L"C:\\tt67\\x\\..\\y.exe", L"C:\\tt67\\\x00E4\x00F6\x00FC.exe" };
static const WCHAR *const kLnkStr[6] = { L"", L"-a -b \"c d\"", L"plain", L"\x00C4\x03A9\x4E2D",
                                         L"0123456789012345678901234567890123456789", L"C:\\tt67\\work" };
static const int kLnkCch[4] = { 260, 1, 5, 0 };

static void *g_lnk, *g_pst;

/* hash of every getter's result (link state fingerprint) */
static uint32_t lnk_state(void *l)
{
    WCHAR b[300];
    WORD hk = 0;
    int sc = 0, ic = 0;
    uint32_t h = 2166136261u;
    HRESULT hr;
    memset(b, 0, sizeof(b));
    hr = VCALL(l, 3, PFN_LnkGetPath)(l, b, 300, NULL, 4 /* SLGP_RAWPATH */);
    h = fnv_acc(fnv_acc(h, &hr, 4), b, wcslen(b) * 2);
    for (int idx = 6; idx <= 10; idx += 2) {
        memset(b, 0, sizeof(b));
        hr = VCALL(l, idx, PFN_LnkGetStr)(l, b, 300);
        h = fnv_acc(fnv_acc(h, &hr, 4), b, wcslen(b) * 2);
    }
    VCALL(l, 12, PFN_LnkGetWord)(l, &hk);
    VCALL(l, 14, PFN_LnkGetInt)(l, &sc);
    memset(b, 0, sizeof(b));
    VCALL(l, 16, PFN_LnkGetIcon)(l, b, 300, &ic);
    h = fnv_acc(fnv_acc(fnv_acc(h, &hk, 2), &sc, 4), &ic, 4);
    return fnv_acc(h, b, wcslen(b) * 2);
}

/* SDK InitPropVariantFromString is header-inline (CoTaskMem copy): same here. */
static HRESULT pv_from_str(const WCHAR *s, SW_PV *pv)
{
    size_t n = (wcslen(s) + 1) * sizeof(WCHAR);
    memset(pv, 0, sizeof(*pv));
    pv->u.pwsz = (WCHAR *)g_pAlloc(n);
    if (!pv->u.pwsz) return E_OUTOFMEMORY;
    memcpy(pv->u.pwsz, s, n);
    pv->vt = VT_LPWSTR;
    return S_OK;
}

static void fuzz_lnk_prop(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    PFN_PSCreateMem pCreate = (PFN_PSCreateMem)gp(hp, "PSCreateMemoryPropertyStore");
    PFN_PSKeyFromName pKey = (PFN_PSKeyFromName)gp(hp, "PSGetPropertyKeyFromName");
    PFN_PSNameFromKey pName = (PFN_PSNameFromKey)gp(hp, "PSGetNameFromPropertyKey");
    PFN_PVToInt32 pToI = (PFN_PVToInt32)gp(hp, "PropVariantToInt32");
    PFN_PVToString pToS = (PFN_PVToString)gp(hp, "PropVariantToString");
    HRESULT hl = g_pCCI ? g_pCCI(&SW_CLSID_ShellLink, NULL, 1, &SW_IID_IShellLinkW, &g_lnk) : E_NOINTERFACE;
    HRESULT hs = pCreate ? pCreate(&SW_IID_IPropertyStore, &g_pst) : E_NOINTERFACE;
    static const WCHAR *const kPName[8] = { L"System.Title", L"System.Author", L"System.Size", L"System.Bogus.Nope", L"",
                                            L"system.title", L"System.ItemNameDisplay", L"System.Comment" };
    static const SW_PROPKEY kFixedKey = { { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 42 };

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.lnk_prop.%03d", step);
        reseed(0x4C4E4B3637505250ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t pi = rng_u32(6);
        uint32_t si = rng_u32(6);
        uint32_t cc = rng_u32(4);
        uint32_t sc = rng_u32(12);
        uint32_t hk = rng_u32(0x10000);
        int ix = (int)rng_u32(20) - 5;
        uint32_t ki = rng_u32(8);
        LONG iv = (LONG)rng_u32(2001) - 1000;
        uint32_t vk = rng_u32(4);
        int lnk_op = op <= 6;
        if ((lnk_op && !g_lnk) || (op == 7 && !(g_pst && g_pAlloc)) || (op >= 8 && !(pKey && pName && pToI && pToS && g_pFree && g_pAlloc))) {
            hr_str(e, sizeof(e), lnk_op ? hl : hs);
            emit(k, "noapi", e, "-");
            continue;
        }
        HRESULT hr = S_OK;
        WCHAR b[300];
        memset(b, 0, sizeof(b));
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            int cch = kLnkCch[cc];
            hr = VCALL(g_lnk, 20, PFN_LnkSetStr)(g_lnk, kLnkPath[pi]);
            HRESULT hg = VCALL(g_lnk, 3, PFN_LnkGetPath)(g_lnk, b, cch, NULL, sc & 1 ? 4 /* SLGP_RAWPATH */ : 0);
            snprintf(val, sizeof(val), "path:%u:%d:%u", pi, cch, sc & 1);
            snprintf(ex, sizeof(ex), "get=%08lX:h=%08X:same=%d", (unsigned long)hg, fnv_ws(b), !wcscmp(b, kLnkPath[pi]));
        } else if (op <= 3) {
            /* 1 arguments, 2 description, 3 working directory: Set at 7/9/11, Get at 6/8/10 */
            static const int kSet[3] = { 11, 7, 9 }, kGet[3] = { 10, 6, 8 };
            static const char *const kNm[3] = { "args", "desc", "wd" };
            int cch = kLnkCch[cc];
            hr = VCALL(g_lnk, kSet[op - 1], PFN_LnkSetStr)(g_lnk, (sc == 0 && op == 2) ? NULL : kLnkStr[si]);
            HRESULT hg = VCALL(g_lnk, kGet[op - 1], PFN_LnkGetStr)(g_lnk, b, cch);
            snprintf(val, sizeof(val), "%s:%u:%d:%d", kNm[op - 1], si, cch, sc == 0 && op == 2);
            snprintf(ex, sizeof(ex), "get=%08lX:h=%08X", (unsigned long)hg, fnv_ws(b));
        } else if (op == 4) {
            WORD gh = 0;
            int gs = -77;
            hr = VCALL(g_lnk, 15, PFN_LnkSetInt)(g_lnk, (int)sc);
            HRESULT h2 = VCALL(g_lnk, 14, PFN_LnkGetInt)(g_lnk, &gs);
            HRESULT h3 = VCALL(g_lnk, 13, PFN_LnkSetWord)(g_lnk, (WORD)hk);
            HRESULT h4 = VCALL(g_lnk, 12, PFN_LnkGetWord)(g_lnk, &gh);
            snprintf(val, sizeof(val), "show_hot:%u:%04X", sc, hk);
            snprintf(ex, sizeof(ex), "%08lX:show=%d:%08lX:%08lX:hot=%04X", (unsigned long)h2, gs, (unsigned long)h3, (unsigned long)h4, gh);
        } else if (op == 5) {
            int gi = -77;
            int cch = kLnkCch[cc];
            hr = VCALL(g_lnk, 17, PFN_LnkSetIcon)(g_lnk, si == 0 ? NULL : kLnkStr[si], ix);
            HRESULT hg = VCALL(g_lnk, 16, PFN_LnkGetIcon)(g_lnk, b, cch, &gi);
            snprintf(val, sizeof(val), "icon:%u:%d:%d", si, ix, cch);
            snprintf(ex, sizeof(ex), "get=%08lX:h=%08X:idx=%d", (unsigned long)hg, fnv_ws(b), gi);
        } else if (op == 6) {
            /* IPersistStream Save -> Load into a fresh link; compare every getter */
            void *ps = NULL, *l2 = NULL, *ps2 = NULL;
            IStream *stm = NULL;
            LARGE_INTEGER zero;
            HRESULT hd0 = E_FAIL, hd1 = E_FAIL, hld = E_FAIL;
            uint32_t s1 = lnk_state(g_lnk), s2 = 0;
            zero.QuadPart = 0;
            hr = VCALL(g_lnk, 0, PFN_QI)(g_lnk, &SW_IID_IPersistStream, &ps);
            if (ps) hd0 = VCALL(ps, 4, PFN_PsIsDirty)(ps);
            if (SUCCEEDED(hr)) hr = g_pCSOH(NULL, TRUE, &stm);
            if (SUCCEEDED(hr)) {
                if (sc < 2) {
                    /* garbage stream instead of a saved link */
                    BYTE junk[64];
                    ULONG wr = 0;
                    fill_bytes(junk, sizeof(junk), hk + 1);
                    if (sc == 1) { junk[0] = 0x4C; junk[1] = junk[2] = junk[3] = 0; } /* plausible header size */
                    stm->lpVtbl->Write(stm, junk, sizeof(junk), &wr);
                } else hr = VCALL(ps, 6, PFN_PsSave)(ps, stm, TRUE);
                hd1 = VCALL(ps, 4, PFN_PsIsDirty)(ps);
            }
            if (SUCCEEDED(hr)) hr = stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
            if (SUCCEEDED(hr)) hr = g_pCCI(&SW_CLSID_ShellLink, NULL, 1, &SW_IID_IShellLinkW, &l2);
            if (SUCCEEDED(hr)) hr = VCALL(l2, 0, PFN_QI)(l2, &SW_IID_IPersistStream, &ps2);
            if (SUCCEEDED(hr)) {
                hld = VCALL(ps2, 5, PFN_PsLoad)(ps2, stm);
                s2 = lnk_state(l2);
            }
            com_rel(ps2); com_rel(l2); com_rel(ps);
            if (stm) stm->lpVtbl->Release(stm);
            snprintf(val, sizeof(val), "persist:%s", sc < 2 ? "junk" : "save");
            snprintf(ex, sizeof(ex), "dirty=%08lX>%08lX:load=%08lX:eq=%d:st=%08X", (unsigned long)hd0, (unsigned long)hd1,
                     (unsigned long)hld, s1 == s2, sc < 2 ? s2 : s1);
        } else if (op == 7) {
            /* memory property store: SetValue / GetValue / GetCount / GetAt */
            static const SW_PROPKEY kKeys[4] = {
                { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } }, 2 },  /* System.Title */
                { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } }, 4 },  /* System.Author */
                { { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 42 },
                { { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 0 },
            };
            SW_PV pv, gv;
            SW_PROPKEY at;
            DWORD cnt = 0;
            uint32_t vh = 0;
            memset(&pv, 0, sizeof(pv)); memset(&gv, 0, sizeof(gv)); memset(&at, 0, sizeof(at));
            if (vk == 0) { pv.vt = VT_I4; pv.u.l = iv; }
            else if (vk == 1) pv_from_str(kLnkStr[si], &pv);
            else if (vk == 2) { pv.vt = VT_UI8; pv.u.u64 = (ULONGLONG)hk << 20; }
            hr = vk == 3 ? S_OK : VCALL(g_pst, 6, PFN_PsSetValue)(g_pst, &kKeys[ki & 3], &pv);
            HRESULT hg = VCALL(g_pst, 5, PFN_PsGetValue)(g_pst, &kKeys[ki & 3], &gv);
            if (gv.vt == VT_I4) vh = (uint32_t)gv.u.l;
            else if (gv.vt == VT_UI8) vh = (uint32_t)(gv.u.u64 >> 8);
            else if (gv.vt == VT_LPWSTR && gv.u.pwsz) vh = fnv_ws(gv.u.pwsz);
            HRESULT hc = VCALL(g_pst, 3, PFN_PsGetCount)(g_pst, &cnt);
            HRESULT ha = VCALL(g_pst, 4, PFN_PsGetAt)(g_pst, ki < 4 ? 0 : cnt + ki, &at);
            unsigned gvt = gv.vt;
            if (g_pPVClear) { g_pPVClear(&pv); g_pPVClear(&gv); }
            snprintf(val, sizeof(val), "pstore:%u:%u:%u", ki & 3, vk, vk == 1 ? si : 0);
            snprintf(ex, sizeof(ex), "get=%08lX:vt=%u:v=%08X:cnt=%08lX/%lu:at=%08lX/%lu", (unsigned long)hg, gvt, vh,
                     (unsigned long)hc, (unsigned long)cnt, (unsigned long)ha, (unsigned long)at.pid);
        } else if (op == 8) {
            /* canonical name <-> key */
            SW_PROPKEY key;
            WCHAR *nm = NULL;
            memset(&key, 0, sizeof(key));
            hr = pKey(kPName[ki], &key);
            HRESULT h2 = pName(SUCCEEDED(hr) ? &key : &kFixedKey, &nm);
            snprintf(val, sizeof(val), "name2key:%u", ki);
            snprintf(ex, sizeof(ex), "key=%08X/%lu:back=%08lX:%08X", fnv(&key.fmtid, sizeof(GUID)), (unsigned long)key.pid,
                     (unsigned long)h2, nm ? fnv_ws(nm) : 0);
            if (nm) g_pFree(nm);
        } else {
            /* PropVariantToInt32 / PropVariantToString conversions incl. small buffers */
            static const WCHAR *const kNum[6] = { L"123", L"-45", L"abc", L"", L"2147483648", L" 7" };
            static const UINT kCch[4] = { 64, 1, 3, 0 };
            SW_PV pv;
            LONG out = -7;
            memset(&pv, 0, sizeof(pv));
            if (vk == 0) { pv.vt = VT_I4; pv.u.l = iv; }
            else if (vk == 1 || vk == 2) pv_from_str(kNum[si], &pv);
            else { pv.vt = VT_UI8; pv.u.u64 = (ULONGLONG)hk << (sc * 3); }
            hr = pToI(&pv, &out);
            HRESULT h2 = pToS(&pv, b, kCch[cc]);
            if (g_pPVClear) g_pPVClear(&pv);
            snprintf(val, sizeof(val), "pvconv:%u:%u:%u", vk, si, kCch[cc]);
            snprintf(ex, sizeof(ex), "i32=%ld:str=%08lX:%08X", SUCCEEDED(hr) ? (long)out : 0L, (unsigned long)h2,
                     kCch[cc] ? fnv_ws(b) : 0);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    com_rel(g_pst);
    com_rel(g_lnk);
    g_pst = g_lnk = NULL;
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    {
        PFN_WerSetFlags pWer = (PFN_WerSetFlags)gp(GetModuleHandleA("kernel32.dll"), "WerSetFlags");
        if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    {
        HMODULE ole = LoadLibraryA("ole32.dll");
        PFN_CoInitializeEx pInit = (PFN_CoInitializeEx)gp(ole, "CoInitializeEx");
        g_pCCI = (PFN_CoCreateInstance)gp(ole, "CoCreateInstance");
        g_pCSOH = (PFN_CreateStreamOnHGlobal)gp(ole, "CreateStreamOnHGlobal");
        g_pAlloc = (PFN_CoTaskMemAlloc)gp(ole, "CoTaskMemAlloc");
        g_pFree = (PFN_CoTaskMemFree)gp(ole, "CoTaskMemFree");
        g_pPVClear = (PFN_PropVariantClear)gp(ole, "PropVariantClear");
        if (pInit) pInit(NULL, COINIT_APARTMENTTHREADED);
    }
    printf("# sweep67_oracle: 5 stateful WIC/D2D/USP10/crypt32/shell-link fuzzers x 200 steps = 1000 transitions\n");
    fuzz_wic_codec();
    fuzz_d2d_geom();
    fuzz_usp_script();
    fuzz_cert_store();
    fuzz_lnk_prop();
    fflush(stdout);
    return 0;
}
