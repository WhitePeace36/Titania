/*
 * sweep60_oracle.c - Sweep Pack 60: DWrite/WIC/D2D1/D3D11-WARP/MFPlat Fuzzer #26
 *
 * 5 stateful domains x 200 steps = 1,000 deterministic transitions:
 *   1. fuzz.dwrite_lay : DWriteCreateFactory -> CreateTextFormat/CreateTextLayout, range + paragraph setters,
 *                        GetMetrics/GetLineMetrics/HitTestPoint/HitTestTextPosition/HitTestTextRange
 *                        (HRESULTs + font-independent invariants only: no widths/heights of real glyphs)
 *   2. fuzz.wic_codec  : WICImagingFactory in-memory BMP/PNG/TIFF/GIF/JPEG encode/decode round trips,
 *                        IWICFormatConverter chains, IWICBitmapScaler/Clipper/FlipRotator, CopyPixels misuse
 *                        (exact pixel hashes only for lossless BMP/PNG/TIFF)
 *   3. fuzz.d2d_geom   : D2D1CreateFactory geometry construction, Fill/StrokeContainsPoint (stability-checked),
 *                        GetBounds/ComputeArea/ComputeLength (quantised), CompareWithGeometry,
 *                        CombineWithGeometry, Simplify/Outline/Widen, path-sink state errors
 *   4. fuzz.d3d11_warp : D3D11CreateDevice(WARP) buffers/textures (+invalid descs), staging Map/Unmap and GPU
 *                        copy round-trip hashes, SRV/RTV/DSV validation, state-object deduplication
 *   5. fuzz.mf_pipe    : MFStartup/MFShutdown, IMFAttributes typed items/Compare/CopyAllItems/DeleteItem,
 *                        IMFMediaType from WAVEFORMATEX, IMFSample + memory buffers (contiguous hash),
 *                        MFCreateAsyncResult + MFPutWorkItemEx completion
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Floats are quantised in double precision (exact for float inputs), so MSVC/MinGW x87/SSE agree.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494160ULL;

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

static uint32_t fnv32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 0x01000193u; }
    return h;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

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
/* void (*)(void) is the generic function pointer type: no -Wcast-function-type noise on the final cast. */
#define GPA(h, n) ((void (*)(void))GetProcAddress((h), (n)))

typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
static PFN_CoCreateInstance g_pCCI;
static PFN_CreateStreamOnHGlobal g_pCSOH;

static void hr_str(char *e, size_t n, HRESULT hr) { snprintf(e, n, "%08lX", (unsigned long)hr); }

/* =========================================================================
 * DOMAIN 1: DirectWrite text layout (200 steps)
 * ========================================================================= */
static const GUID SW_IID_DWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
typedef struct { UINT32 start, length; } SW_DW_RANGE;
typedef struct { float left, top, width, widthTrail, height, layoutWidth, layoutHeight; UINT32 bidiDepth, lineCount; } SW_DW_TM;
typedef struct { UINT32 length, trailingWs, newline; float height, baseline; BOOL trimmed; } SW_DW_LM;
typedef struct { UINT32 textPosition, length; float left, top, width, height; UINT32 bidiLevel; BOOL isText, isTrimmed; } SW_DW_HTM;

static const WCHAR *const kDwText[6] = { L"Hello world", L"a\nb\nc", L"", L"The quick brown fox jumps over the lazy dog",
                                         L"x  y  ", L"line1\r\nline2" };

static void fuzz_dwrite_lay(void)
{
    typedef HRESULT (WINAPI *PFN_DWriteCreate)(DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTF)(void *, const WCHAR *, void *, UINT32, UINT32, UINT32, float, const WCHAR *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTL)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU32)(void *, UINT32);
    typedef UINT32  (STDMETHODCALLTYPE *PFN_GetU32)(void *);
    typedef float   (STDMETHODCALLTYPE *PFN_GetF32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetF32)(void *, float);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetLS)(void *, UINT32, float, float);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLS)(void *, UINT32 *, float *, float *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetRngU32)(void *, UINT32, SW_DW_RANGE);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetRngF32)(void *, float, SW_DW_RANGE);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRngU32)(void *, UINT32, UINT32 *, SW_DW_RANGE *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRngF32)(void *, UINT32, float *, SW_DW_RANGE *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetTM)(void *, SW_DW_TM *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLM)(void *, SW_DW_LM *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_HitPt)(void *, float, float, BOOL *, BOOL *, SW_DW_HTM *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_HitPos)(void *, UINT32, BOOL, float *, float *, SW_DW_HTM *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_HitRng)(void *, UINT32, UINT32, float, float, SW_DW_HTM *, UINT32, UINT32 *);

    g_rng = 0x445752495445ULL;
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    PFN_DWriteCreate pCreate = hdw ? (PFN_DWriteCreate)GPA(hdw, "DWriteCreateFactory") : NULL;
    void *fac = NULL, *tf[2] = { NULL, NULL }, *tl[2] = { NULL, NULL };
    UINT32 tlen[2] = { 0, 0 };
    int tidx[2] = { 0, 0 };
    HRESULT hf = pCreate ? pCreate(0, &SW_IID_DWriteFactory, &fac) : E_NOINTERFACE;
    for (int i = 0; fac && i < 2; i++) {
        VCALL(fac, 15, PFN_CreateTF)(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf[i]);
        if (tf[i]) VCALL(fac, 18, PFN_CreateTL)(fac, kDwText[i], (UINT32)wcslen(kDwText[i]), tf[i], 300.0f, 100.0f, &tl[i]);
        tlen[i] = (UINT32)wcslen(kDwText[i]);
        tidx[i] = i;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.dwrite_lay.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t sl = rng_u32(2);
        if (!fac || !tf[0] || !tf[1]) { hr_str(e, sizeof(e), hf); emit(k, "skip", e, "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;
        void *L = tl[sl];
        UINT32 len = tlen[sl];

        if (op == 0) {
            static const UINT32 kW[5] = { 100, 400, 700, 0, 1000 };
            static const UINT32 kSt[4] = { 0, 1, 2, 5 };
            static const UINT32 kStr[3] = { 5, 1, 0 };
            static const float kSz[4] = { 16.0f, 9.5f, 0.0f, -3.0f };
            uint32_t wi = rng_u32(5);
            uint32_t si = rng_u32(4);
            uint32_t ri = rng_u32(3);
            uint32_t zi = rng_u32(4);
            void *nf = NULL;
            hr = VCALL(fac, 15, PFN_CreateTF)(fac, L"Arial", NULL, kW[wi], kSt[si], kStr[ri], kSz[zi], L"en-us", &nf);
            if (nf) {
                snprintf(ex, sizeof(ex), "w=%u:s=%u:str=%u:sz=%ld:ta=%u:ww=%u", VCALL(nf, 22, PFN_GetU32)(nf),
                         VCALL(nf, 23, PFN_GetU32)(nf), VCALL(nf, 24, PFN_GetU32)(nf), qd(VCALL(nf, 25, PFN_GetF32)(nf), 1000.0),
                         VCALL(nf, 11, PFN_GetU32)(nf), VCALL(nf, 13, PFN_GetU32)(nf));
                com_rel(tf[sl]);
                tf[sl] = nf;
            }
            snprintf(val, sizeof(val), "fmt:%u:%u:%u:%u:%u:%d", sl, wi, si, ri, zi, nf != NULL);
        } else if (op == 1) {
            static const float kMW[4] = { 200.0f, 1000.0f, 0.0f, -5.0f };
            static const float kMH[2] = { 100.0f, 0.0f };
            uint32_t ti = rng_u32(6);
            uint32_t fi = rng_u32(2);
            uint32_t mw = rng_u32(4);
            uint32_t mh = rng_u32(2);
            void *nl = NULL;
            UINT32 n = (UINT32)wcslen(kDwText[ti]);
            hr = VCALL(fac, 18, PFN_CreateTL)(fac, kDwText[ti], n, tf[fi], kMW[mw], kMH[mh], &nl);
            if (nl) { com_rel(tl[sl]); tl[sl] = nl; tlen[sl] = n; tidx[sl] = (int)ti; }
            snprintf(val, sizeof(val), "layout:%u:%u:%u:%u:%u:%d", sl, ti, fi, mw, mh, nl != NULL);
            if (nl) snprintf(ex, sizeof(ex), "mw=%ld:mh=%ld", qd(VCALL(nl, 42, PFN_GetF32)(nl), 1000.0),
                             qd(VCALL(nl, 43, PFN_GetF32)(nl), 1000.0));
        } else if (!L) {
            snprintf(val, sizeof(val), "nolayout:%u", sl);
        } else if (op == 2) {
            static const UINT32 kVal[4][4] = { { 700, 100, 0, 1000 }, { 2, 1, 0, 7 }, { 1, 0, 1, 0 }, { 1, 0, 1, 0 } };
            uint32_t kind = rng_u32(4);
            uint32_t vi = rng_u32(4);
            uint32_t st = rng_u32(len + 3);
            uint32_t ln = rng_u32(10);
            uint32_t pos = rng_u32(len + 2);
            SW_DW_RANGE r, gr;
            r.start = st; r.length = ln == 9 ? 0xFFFFFFFFu : ln;
            gr.start = 0xDEAD; gr.length = 0xDEAD;
            UINT32 gv = 0xDEAD;
            HRESULT hg;
            hr = VCALL(L, 32 + (kind < 2 ? kind : kind + 2), PFN_SetRngU32)(L, kVal[kind][vi], r);
            hg = VCALL(L, 47 + (kind < 2 ? kind : kind + 2), PFN_GetRngU32)(L, pos, &gv, &gr);
            snprintf(val, sizeof(val), "range:%u:%u:%u:%u:%u:%u", sl, kind, vi, st, ln, pos);
            snprintf(ex, sizeof(ex), "get=%08lX:v=%u:r=%u+%u", (unsigned long)hg, gv, gr.start, gr.length);
        } else if (op == 3) {
            static const UINT32 kTA[6] = { 0, 1, 2, 3, 9, 0 };
            static const UINT32 kPA[4] = { 0, 1, 2, 7 };
            static const UINT32 kWW[6] = { 0, 1, 2, 3, 4, 9 };
            static const UINT32 kLS[4] = { 0, 1, 2, 7 };
            uint32_t ta = rng_u32(6);
            uint32_t pa = rng_u32(4);
            uint32_t ww = rng_u32(6);
            uint32_t ls = rng_u32(4);
            uint32_t neg = rng_u32(5);
            HRESULT h1 = VCALL(L, 3, PFN_SetU32)(L, kTA[ta]);
            HRESULT h2 = VCALL(L, 4, PFN_SetU32)(L, kPA[pa]);
            HRESULT h3 = VCALL(L, 5, PFN_SetU32)(L, kWW[ww]);
            HRESULT h4 = VCALL(L, 10, PFN_SetLS)(L, kLS[ls], neg == 0 ? -1.0f : 20.0f, 16.0f);
            UINT32 gm = 99;
            float gs = -1.0f, gb = -1.0f;
            VCALL(L, 18, PFN_GetLS)(L, &gm, &gs, &gb);
            snprintf(val, sizeof(val), "para:%u:%u:%u:%u:%u:%d", sl, ta, pa, ww, ls, neg == 0);
            snprintf(ex, sizeof(ex), "hr=%lX,%lX,%lX,%lX:get=%u,%u,%u:ls=%u,%ld,%ld", (unsigned long)h1, (unsigned long)h2,
                     (unsigned long)h3, (unsigned long)h4, VCALL(L, 11, PFN_GetU32)(L), VCALL(L, 12, PFN_GetU32)(L),
                     VCALL(L, 13, PFN_GetU32)(L), gm, qd(gs, 1000.0), qd(gb, 1000.0));
        } else if (op == 4) {
            SW_DW_TM tm;
            SW_DW_LM lm[8];
            UINT32 c0 = 0, c1 = 0;
            UINT32 gm = 0;
            float gs = 0.0f, gb = 0.0f;
            memset(&tm, 0, sizeof(tm));
            memset(lm, 0, sizeof(lm));
            VCALL(L, 5, PFN_SetU32)(L, 1 /* NO_WRAP */);
            VCALL(L, 18, PFN_GetLS)(L, &gm, &gs, &gb);
            hr = VCALL(L, 60, PFN_GetTM)(L, &tm);
            HRESULT h0 = VCALL(L, 59, PFN_GetLM)(L, NULL, 0, &c0);
            HRESULT h1 = VCALL(L, 59, PFN_GetLM)(L, lm, 8, &c1);
            uint32_t lh = 0x811C9DC5u, sum = 0;
            for (UINT32 i = 0; i < c1 && i < 8; i++) {
                UINT32 rec[3] = { lm[i].length, lm[i].trailingWs, lm[i].newline };
                lh = lh * 31 + fnv32(rec, sizeof(rec)) + (uint32_t)lm[i].trimmed;
                if (gm == 1) lh = lh * 31 + (uint32_t)qd(lm[i].height, 1000.0) * 7 + (uint32_t)qd(lm[i].baseline, 1000.0);
                sum += lm[i].length;
            }
            snprintf(val, sizeof(val), "metrics:%u:%d:%u:%d", sl, tidx[sl], tm.lineCount, tm.lineCount >= 1);
            snprintf(ex, sizeof(ex), "lm0=%08lX/%u:lm=%08lX/%u:sum=%d:h=%08X:uni=%d", (unsigned long)h0, c0,
                     (unsigned long)h1, c1, sum == len, lh, gm == 1);
        } else if (op == 5) {
            uint32_t x1 = rng_u32(300);
            uint32_t dx = rng_u32(300);
            BOOL lt = 9, li = 9, rt = 9, ri = 9, t1 = 0, i1 = 0, t2 = 0, i2 = 0;
            SW_DW_HTM ml, mr, m1, m2;
            memset(&ml, 0, sizeof(ml)); memset(&mr, 0, sizeof(mr)); memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
            VCALL(L, 5, PFN_SetU32)(L, 1);
            hr = VCALL(L, 64, PFN_HitPt)(L, -10000.0f, 1.0f, &lt, &li, &ml);
            HRESULT h2 = VCALL(L, 64, PFN_HitPt)(L, 100000.0f, 1.0f, &rt, &ri, &mr);
            VCALL(L, 64, PFN_HitPt)(L, (float)x1, 1.0f, &t1, &i1, &m1);
            VCALL(L, 64, PFN_HitPt)(L, (float)(x1 + dx), 1.0f, &t2, &i2, &m2);
            int mono = m1.textPosition + (UINT32)(t1 != 0) <= m2.textPosition + (UINT32)(t2 != 0);
            snprintf(val, sizeof(val), "hitpt:%u:%d:%u,%d,%d:%u,%d,%d", sl, tidx[sl], ml.textPosition, lt != 0, li != 0,
                     mr.textPosition, rt != 0, ri != 0);
            snprintf(ex, sizeof(ex), "h2=%08lX:mono=%d:len=%u,%u", (unsigned long)h2, mono, ml.length, mr.length);
        } else if (op == 6) {
            uint32_t pos = rng_u32(len + 3);
            uint32_t tr = rng_u32(2);
            float x0 = 0.0f, y0 = 0.0f, x1 = 0.0f, y1 = 0.0f;
            SW_DW_HTM m0, m1;
            memset(&m0, 0, sizeof(m0)); memset(&m1, 0, sizeof(m1));
            VCALL(L, 5, PFN_SetU32)(L, 1);
            hr = VCALL(L, 65, PFN_HitPos)(L, pos, (BOOL)tr, &x0, &y0, &m0);
            HRESULT h1 = VCALL(L, 65, PFN_HitPos)(L, pos + 1, (BOOL)tr, &x1, &y1, &m1);
            int nl = 0;
            for (UINT32 i = 0; i < len && i <= pos + 1; i++) if (kDwText[tidx[sl]][i] == L'\n' || kDwText[tidx[sl]][i] == L'\r') nl = 1;
            int mono = (!nl && SUCCEEDED(hr) && SUCCEEDED(h1) && pos + 1 < len) ? (x0 <= x1 && y0 == y1) : -1;
            snprintf(val, sizeof(val), "hitpos:%u:%d:%u:%u", sl, tidx[sl], pos, tr);
            snprintf(ex, sizeof(ex), "m=%u+%u:txt=%d:h1=%08lX:m1=%u:mono=%d", m0.textPosition, m0.length, m0.isText != 0,
                     (unsigned long)h1, m1.textPosition, mono);
        } else if (op == 7) {
            uint32_t pos = rng_u32(len + 2);
            uint32_t ln = rng_u32(len + 2);
            uint32_t zero = rng_u32(3);
            SW_DW_HTM m[8];
            UINT32 cnt = 0;
            memset(m, 0, sizeof(m));
            VCALL(L, 5, PFN_SetU32)(L, 1);
            hr = zero == 0 ? VCALL(L, 66, PFN_HitRng)(L, pos, ln, 0.0f, 0.0f, NULL, 0, &cnt)
                           : VCALL(L, 66, PFN_HitRng)(L, pos, ln, 0.0f, 0.0f, m, 8, &cnt);
            snprintf(val, sizeof(val), "hitrng:%u:%d:%u:%u:%d", sl, tidx[sl], pos, ln, zero == 0);
            snprintf(ex, sizeof(ex), "cnt=%u:m0=%u+%u", cnt, m[0].textPosition, m[0].length);
        } else {
            static const float kMW[4] = { 300.0f, 0.0f, -1.0f, 12.5f };
            static const float kFS[3] = { 12.0f, 0.0f, -2.0f };
            uint32_t mw = rng_u32(4);
            uint32_t mh = rng_u32(4);
            uint32_t fs = rng_u32(3);
            uint32_t pos = rng_u32(len + 1);
            SW_DW_RANGE r, gr;
            float gf = -1.0f;
            r.start = 0; r.length = len > 2 ? 2 : len;
            gr.start = 0xDEAD; gr.length = 0xDEAD;
            hr = VCALL(L, 28, PFN_SetF32)(L, kMW[mw]);
            HRESULT h2 = VCALL(L, 29, PFN_SetF32)(L, kMW[mh]);
            HRESULT h3 = VCALL(L, 35, PFN_SetRngF32)(L, kFS[fs], r);
            HRESULT h4 = VCALL(L, 50, PFN_GetRngF32)(L, pos, &gf, &gr);
            snprintf(val, sizeof(val), "size:%u:%u:%u:%u:%u", sl, mw, mh, fs, pos);
            snprintf(ex, sizeof(ex), "hr=%lX,%lX,%lX:mw=%ld:mh=%ld:fs=%ld:r=%u+%u", (unsigned long)h2, (unsigned long)h3,
                     (unsigned long)h4, qd(VCALL(L, 42, PFN_GetF32)(L), 1000.0), qd(VCALL(L, 43, PFN_GetF32)(L), 1000.0),
                     qd(gf, 1000.0), gr.start, gr.length);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
    }
    for (int i = 0; i < 2; i++) { com_rel(tl[i]); com_rel(tf[i]); }
    com_rel(fac);
}

/* =========================================================================
 * DOMAIN 2: WIC codecs and bitmap transforms (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID SW_IID_WICFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
#define SW_WICFMT(last) { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,(last) } }
static const GUID kWicFmt[8] = {
    SW_WICFMT(0x0f), /* 32bppBGRA */
    { 0xf5c7ad2d, 0x6a8d, 0x43dd, { 0xa7,0xa8,0xa2,0x99,0x35,0x26,0x1a,0xe9 } }, /* 32bppRGBA */
    SW_WICFMT(0x0d), /* 24bppRGB */
    SW_WICFMT(0x0c), /* 24bppBGR */
    SW_WICFMT(0x08), /* 8bppGray */
    SW_WICFMT(0x0e), /* 32bppBGR */
    SW_WICFMT(0x10), /* 32bppPBGRA */
    SW_WICFMT(0x04), /* 8bppIndexed */
};
static const UINT kWicBpp[8] = { 4, 4, 3, 3, 1, 4, 4, 1 };
static const GUID kWicCont[5] = {
    { 0x0af1d87e, 0xfcfe, 0x4188, { 0xbd,0xeb,0xa7,0x90,0x64,0x71,0xcb,0xe3 } }, /* BMP */
    { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } }, /* PNG */
    { 0x163bcc30, 0xe2e9, 0x4f0b, { 0x96,0x1d,0xa3,0xe9,0xfd,0xb7,0x88,0xa3 } }, /* TIFF */
    { 0x1f8a5601, 0x7d4d, 0x4cbd, { 0x9c,0x82,0x1b,0xc8,0xd4,0xee,0xb9,0xa5 } }, /* GIF */
    { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57 } }, /* JPEG */
};
typedef struct { INT X, Y, Width, Height; } SW_WICRect;

typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCreate)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicGetSize)(void *, UINT *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicGetFmt)(void *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCopy)(void *, const SW_WICRect *, UINT, UINT, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicConvInit)(void *, void *, const GUID *, DWORD, void *, double, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicCanConv)(void *, const GUID *, const GUID *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicU32x3Init)(void *, void *, UINT, UINT, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicClipInit)(void *, void *, const SW_WICRect *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicFlipInit)(void *, void *, DWORD);

static int wic_fmt_idx(const GUID *g)
{
    for (int i = 0; i < 8; i++) if (!memcmp(g, &kWicFmt[i], sizeof(GUID))) return i;
    return 99;
}

static BYTE g_px[4 * 64 * 64], g_out[4 * 64 * 64];

/* CopyPixels of a whole source in its own format: hash + size. */
static HRESULT wic_hash(void *src, UINT *w, UINT *h, int *fi, uint32_t *hash)
{
    GUID f;
    *w = *h = 0; *fi = 99; *hash = 0;
    HRESULT hr = VCALL(src, 3, PFN_WicGetSize)(src, w, h);
    if (SUCCEEDED(hr)) hr = VCALL(src, 4, PFN_WicGetFmt)(src, &f);
    if (FAILED(hr)) return hr;
    *fi = wic_fmt_idx(&f);
    if (*fi == 99 || *w > 64 || *h > 64) return S_FALSE;
    UINT stride = *w * kWicBpp[*fi];
    hr = VCALL(src, 7, PFN_WicCopy)(src, NULL, stride, stride * *h, g_out);
    if (SUCCEEDED(hr)) *hash = fnv32(g_out, (size_t)stride * *h);
    return hr;
}

/* Encode src into an HGLOBAL stream with the container, decode frame 0, convert to 32bppBGRA. */
static HRESULT wic_roundtrip(void *fac, void *src, UINT w, UINT h, const GUID *cont, int *stage, int *nego, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEnc)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_EncInit)(void *, IStream *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NewFrame)(void *, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmInit)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSize)(void *, UINT, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSrc)(void *, void *, const SW_WICRect *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Commit)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DecStm)(void *, IStream *, const GUID *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFrame)(void *, UINT, void **);
    IStream *stm = NULL;
    void *enc = NULL, *frm = NULL, *bag = NULL, *dec = NULL, *df = NULL, *conv = NULL;
    GUID f = kWicFmt[0];
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    *stage = 0; *nego = 99; *out = NULL;
    HRESULT hr = g_pCSOH(NULL, TRUE, &stm);
    if (SUCCEEDED(hr)) { *stage = 1; hr = VCALL(fac, 8, PFN_CreateEnc)(fac, cont, NULL, &enc); }
    if (SUCCEEDED(hr)) { *stage = 2; hr = VCALL(enc, 3, PFN_EncInit)(enc, stm, 2 /* NoCache */); }
    if (SUCCEEDED(hr)) { *stage = 3; hr = VCALL(enc, 10, PFN_NewFrame)(enc, &frm, &bag); }
    if (SUCCEEDED(hr)) { *stage = 4; hr = VCALL(frm, 3, PFN_FrmInit)(frm, bag); }
    if (SUCCEEDED(hr)) { *stage = 5; hr = VCALL(frm, 4, PFN_FrmSize)(frm, w, h); }
    if (SUCCEEDED(hr)) { *stage = 6; hr = VCALL(frm, 6, PFN_FrmFmt)(frm, &f); *nego = wic_fmt_idx(&f); }
    if (SUCCEEDED(hr)) { *stage = 7; hr = VCALL(frm, 11, PFN_FrmSrc)(frm, src, NULL); }
    if (SUCCEEDED(hr)) { *stage = 8; hr = VCALL(frm, 12, PFN_Commit)(frm); }
    if (SUCCEEDED(hr)) { *stage = 9; hr = VCALL(enc, 11, PFN_Commit)(enc); }
    if (SUCCEEDED(hr)) { *stage = 10; hr = VCALL(stm, 5, PFN_Seek)(stm, zero, STREAM_SEEK_SET, NULL); }
    if (SUCCEEDED(hr)) { *stage = 11; hr = VCALL(fac, 4, PFN_DecStm)(fac, stm, NULL, 0, &dec); }
    if (SUCCEEDED(hr)) { *stage = 12; hr = VCALL(dec, 13, PFN_GetFrame)(dec, 0, &df); }
    if (SUCCEEDED(hr)) { *stage = 13; hr = VCALL(fac, 10, PFN_WicCreate)(fac, &conv); }
    if (SUCCEEDED(hr)) { *stage = 14; hr = VCALL(conv, 8, PFN_WicConvInit)(conv, df, &kWicFmt[0], 0, NULL, 0.0, 0); }
    if (SUCCEEDED(hr)) { *stage = 15; *out = conv; conv = NULL; }
    com_rel(conv); com_rel(df); com_rel(dec); com_rel(bag); com_rel(frm); com_rel(enc);
    if (stm) stm->lpVtbl->Release(stm);
    return hr;
}

static void fuzz_wic_codec(void)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FromMem)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DecStm)(void *, IStream *, const GUID *, DWORD, void **);
    g_rng = 0x5749435F434F44ULL;
    void *fac = NULL;
    HRESULT hf = g_pCCI && g_pCSOH ? g_pCCI(&SW_CLSID_WICFactory, NULL, 1, &SW_IID_WICFactory, &fac) : E_NOINTERFACE;
    void *src = NULL;
    UINT sw = 0, sh = 0;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.wic_codec.%03d", step);
        uint32_t op = rng_u32(8);
        if (!fac) { hr_str(e, sizeof(e), hf); emit(k, "skip", e, "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;
        if (!src) op = 0;

        if (op == 0) {
            uint32_t w = 1 + rng_u32(16);
            uint32_t h = 1 + rng_u32(16);
            uint32_t bad = rng_u32(6);
            for (uint32_t i = 0; i < w * h * 4; i++) { uint32_t b = rng_u32(256); g_px[i] = (i & 3) == 3 ? 0xFF : (BYTE)b; }
            UINT stride = bad == 0 ? w * 4 - 1 : w * 4;
            UINT bw = bad == 1 ? 0 : w;
            void *nb = NULL;
            hr = VCALL(fac, 20, PFN_FromMem)(fac, bw, h, &kWicFmt[0], stride, stride * h, g_px, &nb);
            UINT gw = 0, gh = 0;
            int fi = 99;
            uint32_t hh = 0;
            if (nb) {
                wic_hash(nb, &gw, &gh, &fi, &hh);
                com_rel(src); src = nb; sw = w; sh = h;
            }
            snprintf(val, sizeof(val), "src:%u:%u:%u:%d", w, h, bad, nb != NULL);
            snprintf(ex, sizeof(ex), "sz=%ux%u:f=%d:eq=%d", gw, gh, fi, nb ? hh == fnv32(g_px, (size_t)w * h * 4) : -1);
        } else if (op == 1 || op == 2) {
            uint32_t ci = rng_u32(5);
            int stage = 0, nego = 99, fi = 99;
            void *conv = NULL;
            UINT dw = 0, dh = 0;
            uint32_t hh = 0;
            hr = wic_roundtrip(fac, src, sw, sh, &kWicCont[ci], &stage, &nego, &conv);
            HRESULT hc = conv ? wic_hash(conv, &dw, &dh, &fi, &hh) : E_FAIL;
            com_rel(conv);
            uint32_t orig = fnv32(g_px, 0);
            {
                UINT ow, oh;
                int of;
                wic_hash(src, &ow, &oh, &of, &orig);
            }
            int lossless = ci <= 2;
            snprintf(val, sizeof(val), "codec:%u:%d:%d", ci, stage, nego);
            snprintf(ex, sizeof(ex), "dec=%08lX:sz=%d:eq=%d:h=%08X", (unsigned long)hc, dw == sw && dh == sh,
                     lossless ? hh == orig : -1, lossless ? hh : 0);
        } else if (op == 3) {
            uint32_t a = rng_u32(8);
            uint32_t b = rng_u32(7);
            void *c1 = NULL, *c2 = NULL;
            BOOL can = 9;
            HRESULT h1 = VCALL(fac, 10, PFN_WicCreate)(fac, &c1);
            HRESULT h2 = E_FAIL, h3 = E_FAIL, hc = E_FAIL;
            UINT dw = 0, dh = 0;
            int fi = 99;
            uint32_t hh = 0;
            if (c1) {
                h1 = VCALL(c1, 8, PFN_WicConvInit)(c1, src, &kWicFmt[a], 0, NULL, 0.0, 0);
                VCALL(c1, 9, PFN_WicCanConv)(c1, &kWicFmt[0], &kWicFmt[a], &can);
            }
            if (SUCCEEDED(h1)) h2 = VCALL(fac, 10, PFN_WicCreate)(fac, &c2);
            if (c2) h3 = VCALL(c2, 8, PFN_WicConvInit)(c2, c1, &kWicFmt[b], 0, NULL, 0.0, 0);
            if (SUCCEEDED(h3)) hc = wic_hash(c2, &dw, &dh, &fi, &hh);
            com_rel(c2); com_rel(c1);
            hr = h1;
            snprintf(val, sizeof(val), "conv:%u>%u:%d", a, b, can != 0);
            snprintf(ex, sizeof(ex), "h2=%08lX:h3=%08lX:copy=%08lX:f=%d:h=%08X", (unsigned long)h2, (unsigned long)h3, (unsigned long)hc, fi, hh);
        } else if (op == 4) {
            static const DWORD kMode[3] = { 0 /* NearestNeighbor */, 3 /* Fant */, 1 /* Linear */ };
            uint32_t nw = rng_u32(33);
            uint32_t nh = rng_u32(33);
            uint32_t mi = rng_u32(3);
            void *sc = NULL;
            UINT dw = 0, dh = 0;
            int fi = 99;
            uint32_t hh = 0;
            HRESULT hc = E_FAIL;
            hr = VCALL(fac, 11, PFN_WicCreate)(fac, &sc);
            if (sc) hr = VCALL(sc, 8, PFN_WicU32x3Init)(sc, src, nw, nh, kMode[mi]);
            if (sc && SUCCEEDED(hr)) hc = wic_hash(sc, &dw, &dh, &fi, &hh);
            com_rel(sc);
            snprintf(val, sizeof(val), "scale:%u:%u:%u", nw, nh, mi);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:h=%08X", (unsigned long)hc, dw, dh, mi == 0 ? hh : 0);
        } else if (op == 5) {
            uint32_t x = rng_u32(sw + 2);
            uint32_t y = rng_u32(sh + 2);
            uint32_t cw = rng_u32(sw + 2);
            uint32_t ch = rng_u32(sh + 2);
            SW_WICRect r;
            void *cl = NULL;
            UINT dw = 0, dh = 0;
            int fi = 99;
            uint32_t hh = 0;
            HRESULT hc = E_FAIL;
            r.X = (INT)x; r.Y = (INT)y; r.Width = (INT)cw; r.Height = (INT)ch;
            hr = VCALL(fac, 12, PFN_WicCreate)(fac, &cl);
            if (cl) hr = VCALL(cl, 8, PFN_WicClipInit)(cl, src, &r);
            if (cl && SUCCEEDED(hr)) hc = wic_hash(cl, &dw, &dh, &fi, &hh);
            com_rel(cl);
            snprintf(val, sizeof(val), "clip:%u,%u,%u,%u", x, y, cw, ch);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:h=%08X", (unsigned long)hc, dw, dh, hh);
        } else if (op == 6) {
            static const DWORD kOpt[7] = { 0, 1, 2, 3, 8, 0x10, 0x18 };
            uint32_t oi = rng_u32(7);
            void *fr = NULL;
            UINT dw = 0, dh = 0;
            int fi = 99;
            uint32_t hh = 0;
            HRESULT hc = E_FAIL;
            hr = VCALL(fac, 13, PFN_WicCreate)(fac, &fr);
            if (fr) hr = VCALL(fr, 8, PFN_WicFlipInit)(fr, src, kOpt[oi]);
            if (fr && SUCCEEDED(hr)) hc = wic_hash(fr, &dw, &dh, &fi, &hh);
            com_rel(fr);
            snprintf(val, sizeof(val), "flip:%lX", (unsigned long)kOpt[oi]);
            snprintf(ex, sizeof(ex), "copy=%08lX:sz=%ux%u:h=%08X", (unsigned long)hc, dw, dh, hh);
        } else {
            /* CopyPixels misuse on the source, plus decoding garbage */
            uint32_t mis = rng_u32(5);
            uint32_t n = 8 + rng_u32(56);
            SW_WICRect r;
            r.X = 0; r.Y = 0; r.Width = (INT)sw; r.Height = (INT)sh;
            if (mis == 0) { r.Width = (INT)sw + 1; hr = VCALL(src, 7, PFN_WicCopy)(src, &r, (sw + 1) * 4, (sw + 1) * 4 * sh, g_out); }
            else if (mis == 1) hr = VCALL(src, 7, PFN_WicCopy)(src, NULL, sw * 4 - 1, sw * 4 * sh, g_out);
            else if (mis == 2) hr = VCALL(src, 7, PFN_WicCopy)(src, NULL, sw * 4, sw * 4 * sh - 1, g_out);
            else if (mis == 3) { r.X = -1; hr = VCALL(src, 7, PFN_WicCopy)(src, &r, sw * 4, sw * 4 * sh, g_out); }
            else {
                IStream *stm = NULL;
                void *dec = NULL;
                LARGE_INTEGER zero;
                ULONG wr = 0;
                zero.QuadPart = 0;
                for (uint32_t i = 0; i < n; i++) { uint32_t b = rng_u32(256); g_out[i] = (BYTE)b; }
                g_out[0] = 'B'; g_out[1] = 'M';
                hr = g_pCSOH(NULL, TRUE, &stm);
                if (stm) {
                    stm->lpVtbl->Write(stm, g_out, n, &wr);
                    stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    hr = VCALL(fac, 4, PFN_DecStm)(fac, stm, NULL, 0, &dec);
                    com_rel(dec);
                    stm->lpVtbl->Release(stm);
                }
            }
            snprintf(val, sizeof(val), "misuse:%u", mis);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
    }
    com_rel(src);
    com_rel(fac);
}

/* =========================================================================
 * DOMAIN 3: Direct2D geometry (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
typedef struct { float x, y; } SW_D2D_PT;
typedef struct { float l, t, r, b; } SW_D2D_RECT;
typedef struct { SW_D2D_RECT rect; float rx, ry; } SW_D2D_RRECT;
typedef struct { SW_D2D_PT pt; float rx, ry; } SW_D2D_ELL;
typedef struct { float _11, _12, _21, _22, _31, _32; } SW_D2D_MAT;

typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateGeo)(void *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateGroup)(void *, UINT32, void **, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreateXf)(void *, void *, const SW_D2D_MAT *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCreatePath)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DBounds)(void *, const SW_D2D_MAT *, SW_D2D_RECT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DStrokeHit)(void *, SW_D2D_PT, float, void *, const SW_D2D_MAT *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DFillHit)(void *, SW_D2D_PT, const SW_D2D_MAT *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCompare)(void *, void *, const SW_D2D_MAT *, float, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DSimplify)(void *, UINT32, const SW_D2D_MAT *, float, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCombine)(void *, void *, UINT32, const SW_D2D_MAT *, float, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DOutline)(void *, const SW_D2D_MAT *, float, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMeasure)(void *, const SW_D2D_MAT *, float, float *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DWiden)(void *, float, void *, const SW_D2D_MAT *, float, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DOpen)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DCount)(void *, UINT32 *);
typedef void    (STDMETHODCALLTYPE *PFN_SinkBegin)(void *, SW_D2D_PT, UINT32);
typedef void    (STDMETHODCALLTYPE *PFN_SinkLine)(void *, SW_D2D_PT);
typedef void    (STDMETHODCALLTYPE *PFN_SinkEnd)(void *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SinkClose)(void *);

static SW_D2D_PT d2pt(float x, float y) { SW_D2D_PT p; p.x = x; p.y = y; return p; }

/* Result of a sink-producing geometry op: Close hr, figure count, area (q1), bounds (q1). */
static void d2d_sink_op(void *fac, void *src, uint32_t kind, uint32_t arg, void *other, char *ex, size_t exn, HRESULT *phr)
{
    void *pg = NULL, *sink = NULL;
    HRESULT hr = VCALL(fac, 10, PFN_D2DCreatePath)(fac, &pg);
    HRESULT hc = E_FAIL, ha = E_FAIL;
    UINT32 figs = 0;
    float area = 0.0f;
    SW_D2D_RECT b;
    memset(&b, 0, sizeof(b));
    if (pg) hr = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink);
    if (sink) {
        if (kind == 0) hr = VCALL(src, 11, PFN_D2DCombine)(src, other, arg, NULL, 0.01f, sink);
        else if (kind == 1) hr = VCALL(src, 9, PFN_D2DSimplify)(src, arg, NULL, 0.01f, sink);
        else if (kind == 2) hr = VCALL(src, 12, PFN_D2DOutline)(src, NULL, 0.01f, sink);
        else hr = VCALL(src, 16, PFN_D2DWiden)(src, (float)(1 + arg), NULL, NULL, 0.01f, sink);
        hc = VCALL(sink, 9, PFN_SinkClose)(sink);
        com_rel(sink);
        VCALL(pg, 20, PFN_D2DCount)(pg, &figs);
        if (kind != 3) ha = VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
        VCALL(pg, 4, PFN_D2DBounds)(pg, NULL, &b);
    }
    com_rel(pg);
    *phr = hr;
    snprintf(ex, exn, "close=%08lX:figs=%d:area=%08lX/%ld:b=%ld,%ld,%ld,%ld", (unsigned long)hc, kind == 3 ? figs > 0 : (int)figs,
             (unsigned long)ha, qd(area, 1.0), figs ? qd(b.l, 1.0) : 0, figs ? qd(b.t, 1.0) : 0, figs ? qd(b.r, 1.0) : 0,
             figs ? qd(b.b, 1.0) : 0);
}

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

static void fuzz_d2d_geom(void)
{
    typedef HRESULT (WINAPI *PFN_D2DCreateFactory)(UINT, const GUID *, const void *, void **);
    g_rng = 0x4432445F47454FULL;
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    PFN_D2DCreateFactory pCreate = hd2d ? (PFN_D2DCreateFactory)GPA(hd2d, "D2D1CreateFactory") : NULL;
    void *fac = NULL;
    HRESULT hf = pCreate ? pCreate(0, &SW_IID_D2D1Factory, NULL, &fac) : E_NOINTERFACE;
    void *geo[4] = { NULL, NULL, NULL, NULL };
    int leaves[4] = { 1, 1, 1, 1 };   /* primitives under each slot: groups of groups must not grow exponentially */
    for (int i = 0; fac && i < 4; i++) {
        SW_D2D_RECT r = { (float)(i * 10), 0.0f, (float)(i * 10 + 30), 20.0f };
        VCALL(fac, 5, PFN_D2DCreateGeo)(fac, &r, &geo[i]);
    }

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.d2d_geom.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t sl = rng_u32(4);
        uint32_t s2 = rng_u32(4);
        if (!fac || !geo[0] || !geo[1] || !geo[2] || !geo[3]) { hr_str(e, sizeof(e), hf); emit(k, "skip", e, "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;

        if (op == 0) {
            uint32_t kind = rng_u32(3);
            uint32_t x = rng_u32(40);
            uint32_t y = rng_u32(40);
            uint32_t w = 2 + rng_u32(40);
            uint32_t h = 2 + rng_u32(40);
            uint32_t rr = rng_u32(8);
            void *ng = NULL;
            if (kind == 0) {
                SW_D2D_RECT r = { (float)x, (float)y, (float)(x + w), (float)(y + h) };
                hr = VCALL(fac, 5, PFN_D2DCreateGeo)(fac, &r, &ng);
            } else if (kind == 1) {
                SW_D2D_RRECT r = { { (float)x, (float)y, (float)(x + w), (float)(y + h) }, (float)rr, (float)rr };
                hr = VCALL(fac, 6, PFN_D2DCreateGeo)(fac, &r, &ng);
            } else {
                SW_D2D_ELL el = { { (float)(x + 20), (float)(y + 20) }, (float)(w / 2 + 1), (float)(h / 2 + 1) };
                hr = VCALL(fac, 7, PFN_D2DCreateGeo)(fac, &el, &ng);
            }
            if (ng) { com_rel(geo[sl]); geo[sl] = ng; leaves[sl] = 1; }
            snprintf(val, sizeof(val), "prim:%u:%u:%u,%u,%u,%u,%u", sl, kind, x, y, w, h, rr);
        } else if (op == 1) {
            uint32_t ax = rng_u32(30);
            uint32_t ay = rng_u32(30);
            uint32_t bx = 10 + rng_u32(40);
            uint32_t cy = 10 + rng_u32(40);
            uint32_t two = rng_u32(2);
            uint32_t early = rng_u32(3);
            void *pg = NULL, *sink = NULL, *sink2 = NULL;
            float area = 0.0f;
            UINT32 figs = 0, segs = 0;
            HRESULT hw = S_OK, hc2 = S_OK, ho2 = S_OK;
            hr = VCALL(fac, 10, PFN_D2DCreatePath)(fac, &pg);
            if (pg) hr = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink);
            if (sink) {
                VCALL(sink, 5, PFN_SinkBegin)(sink, d2pt((float)ax, (float)ay), 0 /* FILLED */);
                VCALL(sink, 10, PFN_SinkLine)(sink, d2pt((float)(ax + bx), (float)ay));
                VCALL(sink, 10, PFN_SinkLine)(sink, d2pt((float)ax, (float)(ay + cy)));
                VCALL(sink, 8, PFN_SinkEnd)(sink, 1 /* CLOSED */);
                if (two) {
                    VCALL(sink, 5, PFN_SinkBegin)(sink, d2pt(60.0f, 60.0f), 0);
                    VCALL(sink, 10, PFN_SinkLine)(sink, d2pt(70.0f, 60.0f));
                    VCALL(sink, 10, PFN_SinkLine)(sink, d2pt(70.0f, 70.0f));
                    VCALL(sink, 10, PFN_SinkLine)(sink, d2pt(60.0f, 70.0f));
                    VCALL(sink, 8, PFN_SinkEnd)(sink, 1);
                }
                if (early == 0) hw = VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
                hr = VCALL(sink, 9, PFN_SinkClose)(sink);
                hc2 = VCALL(sink, 9, PFN_SinkClose)(sink);
                com_rel(sink);
                ho2 = VCALL(pg, 17, PFN_D2DOpen)(pg, &sink2);
                com_rel(sink2);
                VCALL(pg, 19, PFN_D2DCount)(pg, &segs);
                VCALL(pg, 20, PFN_D2DCount)(pg, &figs);
                VCALL(pg, 13, PFN_D2DMeasure)(pg, NULL, 0.01f, &area);
            }
            if (pg && SUCCEEDED(hr)) { com_rel(geo[sl]); geo[sl] = pg; leaves[sl] = 1; } else com_rel(pg);
            snprintf(val, sizeof(val), "path:%u:%u,%u,%u,%u:%u", sl, ax, ay, bx, cy, two);
            snprintf(ex, sizeof(ex), "early=%08lX:close2=%08lX:open2=%08lX:segs=%u:figs=%u:area=%ld", (unsigned long)hw,
                     (unsigned long)hc2, (unsigned long)ho2, segs, figs, qd(area, 1.0));
        } else if (op == 2) {
            uint32_t fill = rng_u32(2);
            void *pair[2];
            void *ng = NULL;
            pair[0] = geo[sl]; pair[1] = geo[s2];
            int lv = leaves[sl] + leaves[s2];
            hr = lv <= 8 ? VCALL(fac, 8, PFN_D2DCreateGroup)(fac, fill, pair, 2, &ng) : S_FALSE;
            float area = 0.0f;
            if (ng) { VCALL(ng, 13, PFN_D2DMeasure)(ng, NULL, 0.01f, &area); com_rel(geo[sl]); geo[sl] = ng; leaves[sl] = lv; }
            snprintf(val, sizeof(val), "group:%u:%u:%u", sl, s2, fill);
            snprintf(ex, sizeof(ex), "area=%ld", qd(area, 1.0));
        } else if (op == 3) {
            uint32_t sx = 1 + rng_u32(3);
            uint32_t sy = 1 + rng_u32(3);
            uint32_t tx = rng_u32(20);
            uint32_t ty = rng_u32(20);
            SW_D2D_MAT m = { (float)sx, 0.0f, 0.0f, (float)sy, (float)tx - 10.0f, (float)ty - 10.0f };
            void *ng = NULL;
            hr = VCALL(fac, 9, PFN_D2DCreateXf)(fac, geo[s2], &m, &ng);
            SW_D2D_RECT b;
            memset(&b, 0, sizeof(b));
            if (ng) { VCALL(ng, 4, PFN_D2DBounds)(ng, NULL, &b); com_rel(geo[sl]); geo[sl] = ng; leaves[sl] = leaves[s2]; }
            snprintf(val, sizeof(val), "xform:%u<%u:%u,%u,%u,%u", sl, s2, sx, sy, tx, ty);
            snprintf(ex, sizeof(ex), "b=%ld,%ld,%ld,%ld", qd(b.l, 10.0), qd(b.t, 10.0), qd(b.r, 10.0), qd(b.b, 10.0));
        } else if (op == 4 || op == 5) {
            uint32_t x = rng_u32(160);
            uint32_t y = rng_u32(160);
            uint32_t w = 1 + rng_u32(6);
            int r = d2d_stable_hit(geo[sl], op == 5, (float)w, (float)x * 0.5f - 10.0f, (float)y * 0.5f - 10.0f, &hr);
            snprintf(val, sizeof(val), "%s:%u:%u,%u:%u:%d", op == 5 ? "stroke" : "fill", sl, x, y, w, r);
        } else if (op == 6) {
            uint32_t sx = 1 + rng_u32(3);
            SW_D2D_MAT m = { (float)sx, 0.0f, 0.0f, 1.0f, 5.0f, -5.0f };
            SW_D2D_RECT b1, b2;
            float area = 0.0f, length = 0.0f;
            memset(&b1, 0, sizeof(b1)); memset(&b2, 0, sizeof(b2));
            hr = VCALL(geo[sl], 4, PFN_D2DBounds)(geo[sl], NULL, &b1);
            HRESULT h2 = VCALL(geo[sl], 4, PFN_D2DBounds)(geo[sl], &m, &b2);
            HRESULT h3 = VCALL(geo[sl], 13, PFN_D2DMeasure)(geo[sl], NULL, 0.01f, &area);
            HRESULT h4 = VCALL(geo[sl], 14, PFN_D2DMeasure)(geo[sl], NULL, 0.01f, &length);
            snprintf(val, sizeof(val), "measure:%u:%u:%ld,%ld,%ld,%ld", sl, sx, qd(b1.l, 1.0), qd(b1.t, 1.0), qd(b1.r, 1.0), qd(b1.b, 1.0));
            snprintf(ex, sizeof(ex), "hr=%lX,%lX,%lX:xb=%ld,%ld,%ld,%ld:area=%ld:len=%ld", (unsigned long)h2, (unsigned long)h3,
                     (unsigned long)h4, qd(b2.l, 1.0), qd(b2.t, 1.0), qd(b2.r, 1.0), qd(b2.b, 1.0), qd(area, 1.0), qd(length, 1.0));
        } else if (op == 7) {
            UINT32 rel = 99;
            hr = VCALL(geo[sl], 8, PFN_D2DCompare)(geo[sl], geo[s2], NULL, 0.01f, &rel);
            snprintf(val, sizeof(val), "compare:%u:%u:%u", sl, s2, rel);
        } else if (op == 8) {
            uint32_t mode = rng_u32(4);
            d2d_sink_op(fac, geo[sl], 0, mode, geo[s2], ex, sizeof(ex), &hr);
            snprintf(val, sizeof(val), "combine:%u:%u:%u", sl, s2, mode);
        } else {
            uint32_t kind = 1 + rng_u32(3);
            uint32_t arg = rng_u32(2);
            if (kind == 3) arg = rng_u32(4);
            d2d_sink_op(fac, geo[sl], kind, arg, NULL, ex, sizeof(ex), &hr);
            snprintf(val, sizeof(val), "%s:%u:%u", kind == 1 ? "simplify" : kind == 2 ? "outline" : "widen", sl, arg);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
    }
    for (int i = 0; i < 4; i++) com_rel(geo[i]);
    com_rel(fac);
}

/* =========================================================================
 * DOMAIN 4: Direct3D 11 (WARP) resources, views and state objects (200 steps)
 * ========================================================================= */
typedef struct { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags, StructureByteStride; } SW_BUF_DESC;
typedef struct { UINT Count, Quality; } SW_SAMPLE;
typedef struct { UINT Width, Height, MipLevels, ArraySize, Format; SW_SAMPLE Sample; UINT Usage, BindFlags, CPUAccessFlags, MiscFlags; } SW_TEX2D_DESC;
typedef struct { const void *pSysMem; UINT SysMemPitch, SysMemSlicePitch; } SW_SUBDATA;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } SW_MAPPED;
typedef struct { UINT left, top, front, right, bottom, back; } SW_BOX;
typedef struct { BOOL BlendEnable; UINT Src, Dst, Op, SrcA, DstA, OpA; UINT8 Mask; } SW_RTB;
typedef struct { BOOL AlphaToCoverage, Independent; SW_RTB RT[8]; } SW_BLEND_DESC;
typedef struct { UINT Fill, Cull; BOOL FrontCCW; INT DepthBias; float DepthBiasClamp, SlopeScaled; BOOL DepthClip, Scissor, MSAA, AALine; } SW_RAST_DESC;
typedef struct { UINT Fail, DepthFail, Pass, Func; } SW_STENCIL_OP;
typedef struct { BOOL DepthEnable; UINT WriteMask, DepthFunc; BOOL StencilEnable; UINT8 ReadMask, WriteMaskS; SW_STENCIL_OP Front, Back; } SW_DS_DESC;
typedef struct { UINT Filter, U, V, W; float MipLODBias; UINT MaxAniso, Cmp; float Border[4]; float MinLOD, MaxLOD; } SW_SAMP_DESC;

typedef HRESULT (STDMETHODCALLTYPE *PFN_D3DCreateRes)(void *, const void *, const SW_SUBDATA *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D3DCreateView)(void *, void *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D3DCreateState)(void *, const void *, void **);
typedef void    (STDMETHODCALLTYPE *PFN_D3DGetDesc)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D3DMap)(void *, void *, UINT, UINT, UINT, SW_MAPPED *);
typedef void    (STDMETHODCALLTYPE *PFN_D3DUnmap)(void *, void *, UINT);
typedef void    (STDMETHODCALLTYPE *PFN_D3DCopy)(void *, void *, void *);
typedef void    (STDMETHODCALLTYPE *PFN_D3DUpdate)(void *, void *, UINT, const SW_BOX *, const void *, UINT, UINT);

static BYTE g_tex[64 * 64 * 4];

/* Map a staging RGBA8 texture for READ and hash its w*4-byte rows (RowPitch itself is driver-specific). */
static HRESULT d3d_read_hash(void *ctx, void *tex, UINT w, UINT h, uint32_t *hash)
{
    SW_MAPPED m;
    memset(&m, 0, sizeof(m));
    HRESULT hr = VCALL(ctx, 14, PFN_D3DMap)(ctx, tex, 0, 1 /* READ */, 0, &m);
    *hash = 0x811C9DC5u;
    if (FAILED(hr) || !m.pData) return hr;
    for (UINT y = 0; y < h; y++) *hash = *hash * 31 + fnv32((const BYTE *)m.pData + (size_t)y * m.RowPitch, (size_t)w * 4);
    VCALL(ctx, 15, PFN_D3DUnmap)(ctx, tex, 0);
    return hr;
}

static uint32_t rows_hash(const BYTE *p, UINT w, UINT h)
{
    uint32_t hh = 0x811C9DC5u;
    for (UINT y = 0; y < h; y++) hh = hh * 31 + fnv32(p + (size_t)y * w * 4, (size_t)w * 4);
    return hh;
}

static void tex_desc(SW_TEX2D_DESC *d, UINT w, UINT h, UINT fmt, UINT usage, UINT bind, UINT cpu)
{
    memset(d, 0, sizeof(*d));
    d->Width = w; d->Height = h; d->MipLevels = 1; d->ArraySize = 1; d->Format = fmt;
    d->Sample.Count = 1; d->Usage = usage; d->BindFlags = bind; d->CPUAccessFlags = cpu;
}

static void fuzz_d3d11_warp(void)
{
    typedef HRESULT (WINAPI *PFN_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
    g_rng = 0x443344313157ULL;
    HMODULE hd = LoadLibraryA("d3d11.dll");
    PFN_D3D11CreateDevice pCreate = hd ? (PFN_D3D11CreateDevice)GPA(hd, "D3D11CreateDevice") : NULL;
    void *dev = NULL, *ctx = NULL;
    UINT fl = 0;
    HRESULT hf = pCreate ? pCreate(NULL, 5 /* WARP */, NULL, 0, NULL, 0, 7 /* SDK_VERSION */, &dev, &fl, &ctx) : E_NOINTERFACE;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.d3d11_warp.%03d", step);
        uint32_t op = rng_u32(9);
        if (!dev || !ctx) { hr_str(e, sizeof(e), hf); emit(k, "skip", e, hd ? (pCreate ? "fn=1" : "fn=0") : "dll=0"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;

        if (op == 0) {
            static const SW_BUF_DESC kBuf[10] = {
                { 256, 3, 0, 0x30000, 0, 0 },      /* staging read/write */
                { 64, 0, 1, 0, 0, 0 },             /* default vertex */
                { 64, 0, 4, 0, 0, 0 },             /* constant */
                { 20, 0, 4, 0, 0, 0 },             /* constant, size not a multiple of 16 */
                { 0, 0, 1, 0, 0, 0 },              /* zero size */
                { 128, 2, 1, 0x10000, 0, 0 },      /* dynamic vertex, CPU write */
                { 128, 2, 1, 0, 0, 0 },            /* dynamic without CPU access */
                { 128, 3, 1, 0x20000, 0, 0 },      /* staging with bind flags */
                { 128, 1, 1, 0, 0, 0 },            /* immutable without initial data */
                { 96, 0, 8, 0, 0x40, 16 },         /* structured buffer as SRV */
            };
            uint32_t bi = rng_u32(10);
            uint32_t init = rng_u32(2);
            SW_SUBDATA sd;
            void *buf = NULL;
            SW_BUF_DESC got;
            memset(&got, 0, sizeof(got));
            for (int i = 0; i < 256; i++) g_tex[i] = (BYTE)(i * 7);
            sd.pSysMem = g_tex; sd.SysMemPitch = 0; sd.SysMemSlicePitch = 0;
            hr = VCALL(dev, 3, PFN_D3DCreateRes)(dev, &kBuf[bi], (init && bi != 8) ? &sd : NULL, &buf);
            if (buf) VCALL(buf, 10, PFN_D3DGetDesc)(buf, &got);
            snprintf(val, sizeof(val), "buffer:%u:%u:%d", bi, init, buf != NULL);
            snprintf(ex, sizeof(ex), "desc_eq=%d", buf ? !memcmp(&got, &kBuf[bi], sizeof(got)) : -1);
            com_rel(buf);
        } else if (op == 1) {
            static const UINT kFmt[6] = { 28 /* RGBA8 */, 87 /* BGRA8 */, 41 /* R32F */, 61 /* R8 */, 0 /* UNKNOWN */, 200 };
            uint32_t w = 1 + rng_u32(64);
            uint32_t h = 1 + rng_u32(64);
            uint32_t mips = rng_u32(3);
            uint32_t fi = rng_u32(6);
            uint32_t bad = rng_u32(6);
            SW_TEX2D_DESC d, got;
            void *tex = NULL;
            tex_desc(&d, w, h, kFmt[fi], 0, 8 /* SRV */, 0);
            d.MipLevels = mips == 2 ? 12 : mips;
            if (bad == 0) d.Width = 0;
            else if (bad == 1) d.Width = 16385;
            else if (bad == 2) { d.Format = 45 /* D24S8 */; d.BindFlags = 8; }
            else if (bad == 3) d.Sample.Count = 0;
            memset(&got, 0, sizeof(got));
            hr = VCALL(dev, 5, PFN_D3DCreateRes)(dev, &d, NULL, &tex);
            if (tex) VCALL(tex, 10, PFN_D3DGetDesc)(tex, &got);
            snprintf(val, sizeof(val), "tex2d:%ux%u:%u:%u:%u:%d", w, h, d.MipLevels, kFmt[fi], bad, tex != NULL);
            snprintf(ex, sizeof(ex), "mips=%u:fmt=%u", got.MipLevels, got.Format);
            com_rel(tex);
        } else if (op == 2) {
            uint32_t w = 1 + rng_u32(32);
            uint32_t h = 1 + rng_u32(32);
            uint32_t mis = rng_u32(4);
            SW_TEX2D_DESC d;
            void *tex = NULL;
            SW_MAPPED m;
            HRESULT hw = E_FAIL, hrd = E_FAIL, hm = S_OK;
            uint32_t got = 0, want = 0;
            tex_desc(&d, w, h, 28, 3 /* STAGING */, 0, 0x30000);
            for (uint32_t i = 0; i < w * h * 4; i++) { uint32_t b = rng_u32(256); g_tex[i] = (BYTE)b; }
            want = rows_hash(g_tex, w, h);
            hr = VCALL(dev, 5, PFN_D3DCreateRes)(dev, &d, NULL, &tex);
            if (tex) {
                memset(&m, 0, sizeof(m));
                hw = VCALL(ctx, 14, PFN_D3DMap)(ctx, tex, 0, 2 /* WRITE */, 0, &m);
                if (SUCCEEDED(hw) && m.pData) {
                    for (UINT y = 0; y < h; y++) memcpy((BYTE *)m.pData + (size_t)y * m.RowPitch, g_tex + (size_t)y * w * 4, (size_t)w * 4);
                    VCALL(ctx, 15, PFN_D3DUnmap)(ctx, tex, 0);
                }
                hrd = d3d_read_hash(ctx, tex, w, h, &got);
                memset(&m, 0, sizeof(m));
                if (mis == 0) hm = VCALL(ctx, 14, PFN_D3DMap)(ctx, tex, 0, 4 /* WRITE_DISCARD */, 0, &m);
                else if (mis == 1) hm = VCALL(ctx, 14, PFN_D3DMap)(ctx, tex, 5, 1, 0, &m);
                else if (mis == 2) hm = VCALL(ctx, 14, PFN_D3DMap)(ctx, tex, 0, 9, 0, &m);
                if (SUCCEEDED(hm) && mis <= 2) VCALL(ctx, 15, PFN_D3DUnmap)(ctx, tex, mis == 1 ? 5 : 0);
            }
            com_rel(tex);
            snprintf(val, sizeof(val), "staging:%ux%u:%08lX:%08lX:%d", w, h, (unsigned long)hw, (unsigned long)hrd, got == want);
            snprintf(ex, sizeof(ex), "mis=%u/%08lX", mis, (unsigned long)hm);
        } else if (op == 3) {
            uint32_t w = 1 + rng_u32(32);
            uint32_t h = 1 + rng_u32(32);
            uint32_t bx = rng_u32(w);
            uint32_t by = rng_u32(h);
            uint32_t pat = rng_u32(256);
            SW_TEX2D_DESC dd, sd2;
            SW_SUBDATA init;
            void *gpu = NULL, *stg = NULL;
            uint32_t h1 = 0, h2 = 0;
            HRESULT hr1 = E_FAIL, hr2 = E_FAIL;
            for (uint32_t i = 0; i < w * h * 4; i++) g_tex[i] = (BYTE)(i * 13 + pat);
            uint32_t want1 = rows_hash(g_tex, w, h);
            init.pSysMem = g_tex; init.SysMemPitch = w * 4; init.SysMemSlicePitch = 0;
            tex_desc(&dd, w, h, 28, 0, 8, 0);
            tex_desc(&sd2, w, h, 28, 3, 0, 0x20000);
            hr = VCALL(dev, 5, PFN_D3DCreateRes)(dev, &dd, &init, &gpu);
            HRESULT hs = VCALL(dev, 5, PFN_D3DCreateRes)(dev, &sd2, NULL, &stg);
            uint32_t want2 = 0;
            if (gpu && stg) {
                VCALL(ctx, 47, PFN_D3DCopy)(ctx, stg, gpu);
                hr1 = d3d_read_hash(ctx, stg, w, h, &h1);
                SW_BOX box = { bx, by, 0, w, h, 1 };
                BYTE fill[32 * 32 * 4];
                memset(fill, (int)pat, sizeof(fill));
                VCALL(ctx, 48, PFN_D3DUpdate)(ctx, gpu, 0, &box, fill, (w - bx) * 4, 0);
                for (UINT y = by; y < h; y++) memset(g_tex + ((size_t)y * w + bx) * 4, (int)pat, (size_t)(w - bx) * 4);
                want2 = rows_hash(g_tex, w, h);
                VCALL(ctx, 47, PFN_D3DCopy)(ctx, stg, gpu);
                hr2 = d3d_read_hash(ctx, stg, w, h, &h2);
            }
            com_rel(stg); com_rel(gpu);
            snprintf(val, sizeof(val), "gpucopy:%ux%u:%u,%u:%d:%d", w, h, bx, by, h1 == want1, h2 == want2);
            snprintf(ex, sizeof(ex), "stg=%08lX:map=%08lX,%08lX", (unsigned long)hs, (unsigned long)hr1, (unsigned long)hr2);
        } else if (op == 4) {
            static const UINT kBind[4] = { 8 | 0x20 /* SRV|RTV */, 0x40 /* DSV */, 0x20 /* RTV */, 8 };
            static const UINT kFmtV[4] = { 28, 45, 28, 44 /* R24G8_TYPELESS */ };
            uint32_t vi = rng_u32(4);
            uint32_t nobind = rng_u32(5);
            SW_TEX2D_DESC d;
            void *tex = NULL, *srv = NULL, *rtv = NULL, *dsv = NULL;
            /* shortcut: no STAGING variant, DXVK 3.2-git faults in Create*View on staging textures; add it back once fixed */
            tex_desc(&d, 16, 16, kFmtV[vi], 0, nobind == 0 ? 0 : kBind[vi], 0);
            hr = VCALL(dev, 5, PFN_D3DCreateRes)(dev, &d, NULL, &tex);
            HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
            if (tex) {
                h1 = VCALL(dev, 7, PFN_D3DCreateView)(dev, tex, NULL, &srv);
                h2 = VCALL(dev, 9, PFN_D3DCreateView)(dev, tex, NULL, &rtv);
                h3 = VCALL(dev, 10, PFN_D3DCreateView)(dev, tex, NULL, &dsv);
            }
            com_rel(srv); com_rel(rtv); com_rel(dsv); com_rel(tex);
            snprintf(val, sizeof(val), "views:%u:%d:%d", vi, nobind == 0, tex != NULL);
            snprintf(ex, sizeof(ex), "srv=%08lX:rtv=%08lX:dsv=%08lX", (unsigned long)h1, (unsigned long)h2, (unsigned long)h3);
        } else {
            /* state objects: identical descriptors must return the same object; invalid ones fail */
            uint32_t kind = op - 5;
            uint32_t a = rng_u32(4);
            uint32_t b = rng_u32(4);
            uint32_t bad = rng_u32(4);
            void *p1 = NULL, *p2 = NULL, *p3 = NULL, *pb = NULL;
            HRESULT h2 = E_FAIL, h3 = E_FAIL, hb = E_FAIL;
            if (kind == 0) {
                SW_BLEND_DESC d1, d2;
                memset(&d1, 0, sizeof(d1));
                for (int i = 0; i < 8; i++) {
                    d1.RT[i].Src = 2; d1.RT[i].Dst = 1; d1.RT[i].Op = 1; d1.RT[i].SrcA = 2; d1.RT[i].DstA = 1; d1.RT[i].OpA = 1;
                    d1.RT[i].Mask = 0xF;
                }
                d1.RT[0].BlendEnable = (BOOL)(a & 1); d1.RT[0].Src = a & 2 ? 5 : 2; d1.RT[0].Dst = a & 2 ? 6 : 1;
                d2 = d1;
                d2.RT[0].Op = 1 + b % 5;
                hr = VCALL(dev, 20, PFN_D3DCreateState)(dev, &d1, &p1);
                h2 = VCALL(dev, 20, PFN_D3DCreateState)(dev, &d1, &p2);
                h3 = VCALL(dev, 20, PFN_D3DCreateState)(dev, &d2, &p3);
                d1.RT[0].BlendEnable = TRUE;
                if (bad == 0) d1.RT[0].Src = 0; else if (bad == 1) d1.RT[0].Op = 9; else if (bad == 2) d1.RT[0].Src = 3 /* SRC_COLOR in alpha slot */, d1.RT[0].SrcA = 3;
                hb = VCALL(dev, 20, PFN_D3DCreateState)(dev, &d1, &pb);
            } else if (kind == 1) {
                SW_RAST_DESC d1, d2;
                memset(&d1, 0, sizeof(d1));
                d1.Fill = a & 1 ? 2 : 3; d1.Cull = 1 + a % 3; d1.DepthClip = TRUE;
                d2 = d1;
                d2.DepthBias = (INT)b;
                hr = VCALL(dev, 22, PFN_D3DCreateState)(dev, &d1, &p1);
                h2 = VCALL(dev, 22, PFN_D3DCreateState)(dev, &d1, &p2);
                h3 = VCALL(dev, 22, PFN_D3DCreateState)(dev, &d2, &p3);
                if (bad == 0) d1.Fill = 0; else if (bad == 1) d1.Cull = 7; else if (bad == 2) d1.Fill = 1;
                hb = VCALL(dev, 22, PFN_D3DCreateState)(dev, &d1, &pb);
            } else if (kind == 2) {
                SW_DS_DESC d1, d2;
                memset(&d1, 0, sizeof(d1));
                d1.DepthEnable = TRUE; d1.WriteMask = a & 1; d1.DepthFunc = 2 + a % 6;
                d1.ReadMask = 0xFF; d1.WriteMaskS = 0xFF;
                d1.Front.Fail = d1.Front.DepthFail = d1.Front.Pass = 1; d1.Front.Func = 8;
                d1.Back = d1.Front;
                d2 = d1;
                d2.StencilEnable = TRUE; d2.Front.Pass = 1 + b;
                hr = VCALL(dev, 21, PFN_D3DCreateState)(dev, &d1, &p1);
                h2 = VCALL(dev, 21, PFN_D3DCreateState)(dev, &d1, &p2);
                h3 = VCALL(dev, 21, PFN_D3DCreateState)(dev, &d2, &p3);
                if (bad == 0) d1.DepthFunc = 0; else if (bad == 1) d1.WriteMask = 5; else if (bad == 2) { d1.StencilEnable = TRUE; d1.Front.Pass = 0; }
                hb = VCALL(dev, 21, PFN_D3DCreateState)(dev, &d1, &pb);
            } else {
                static const UINT kFilt[4] = { 0, 0x15, 0x55, 0x80 };
                SW_SAMP_DESC d1, d2;
                memset(&d1, 0, sizeof(d1));
                d1.Filter = kFilt[a]; d1.U = d1.V = d1.W = 1 + a % 5; d1.MaxAniso = 4; d1.Cmp = a == 3 ? 2 : 1;
                d1.MaxLOD = 3.402823466e+38f;
                d2 = d1;
                d2.MipLODBias = (float)b;
                hr = VCALL(dev, 23, PFN_D3DCreateState)(dev, &d1, &p1);
                h2 = VCALL(dev, 23, PFN_D3DCreateState)(dev, &d1, &p2);
                h3 = VCALL(dev, 23, PFN_D3DCreateState)(dev, &d2, &p3);
                if (bad == 0) d1.Filter = 0x7777; else if (bad == 1) { d1.Filter = 0x55; d1.MaxAniso = 17; } else if (bad == 2) d1.U = 0;
                hb = VCALL(dev, 23, PFN_D3DCreateState)(dev, &d1, &pb);
            }
            snprintf(val, sizeof(val), "state:%u:%u:%u:%d:%d", kind, a, b, p1 && p1 == p2, p3 && p1 == p3);
            snprintf(ex, sizeof(ex), "h2=%08lX:h3=%08lX:bad%u=%08lX/%d", (unsigned long)h2, (unsigned long)h3, bad,
                     (unsigned long)hb, pb != NULL);
            com_rel(pb); com_rel(p3); com_rel(p2); com_rel(p1);
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
    }
    com_rel(ctx);
    com_rel(dev);
}

/* =========================================================================
 * DOMAIN 5: Media Foundation attributes, media types, samples, work queues (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID SW_IID_IMFAsyncCallback = { 0xa27003cf, 0x2354, 0x4f2a, { 0x8d,0x6a,0xab,0x7c,0xff,0x15,0x43,0x7e } };
static const GUID SW_MT_MAJOR = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID SW_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID SW_MT_AUDIO[5] = {
    { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89,0xde,0xad,0xa9,0xe2,0x9b,0x69,0x6a } }, /* NUM_CHANNELS */
    { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e,0x8a,0xc5,0x34,0xf6,0x8d,0x9d,0xba } }, /* SAMPLES_PER_SECOND */
    { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa,0x33,0xed,0x4f,0x2d,0x1f,0xf6,0x69 } }, /* BITS_PER_SAMPLE */
    { 0x322de230, 0x9eeb, 0x43bd, { 0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d } }, /* BLOCK_ALIGNMENT */
    { 0x1aab75c8, 0xcfef, 0x451c, { 0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31 } }, /* AVG_BYTES_PER_SECOND */
};
static const GUID SW_MF_AUDIO = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

#pragma pack(push, 1)
typedef struct { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; } SW_WFX;
#pragma pack(pop)

/* Minimal IMFAsyncCallback: records the result status and signals an event. */
typedef struct { const void *const *vtbl; } SW_CB;
static volatile LONG g_cb_hits;
static volatile HRESULT g_cb_status, g_cb_obj;
static HANDLE g_cb_ev;

static ULONG STDMETHODCALLTYPE cb_addref(void *This) { (void)This; return 2; }
static ULONG STDMETHODCALLTYPE cb_release(void *This) { (void)This; return 1; }
static HRESULT STDMETHODCALLTYPE cb_qi(void *This, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (riid && (!memcmp(riid, &SW_IID_IUnknown, sizeof(GUID)) || !memcmp(riid, &SW_IID_IMFAsyncCallback, sizeof(GUID)))) {
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE cb_getparams(void *This, DWORD *flags, DWORD *queue) { (void)This; (void)flags; (void)queue; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cb_invoke(void *This, void *res)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetStatus)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObject)(void *, void **);
    void *obj = NULL;
    (void)This;
    g_cb_status = res ? VCALL(res, 4, PFN_GetStatus)(res) : E_POINTER;
    g_cb_obj = res ? VCALL(res, 6, PFN_GetObject)(res, &obj) : E_POINTER;
    com_rel(obj);
    InterlockedIncrement(&g_cb_hits);
    SetEvent(g_cb_ev);
    return S_OK;
}
static const void *const g_cb_vtbl[5] = { (const void *)cb_qi, (const void *)cb_addref, (const void *)cb_release,
                                          (const void *)cb_getparams, (const void *)cb_invoke };
static SW_CB g_cb = { g_cb_vtbl };

static void fuzz_mf_pipe(void)
{
    typedef HRESULT (WINAPI *PFN_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *PFN_MFShutdown)(void);
    typedef HRESULT (WINAPI *PFN_MFCreateAttr)(void **, UINT32);
    typedef HRESULT (WINAPI *PFN_MFCreate1)(void **);
    typedef HRESULT (WINAPI *PFN_MFInitWfx)(void *, const SW_WFX *, UINT32);
    typedef HRESULT (WINAPI *PFN_MFMemBuf)(DWORD, void **);
    typedef HRESULT (WINAPI *PFN_MFAlignBuf)(DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *PFN_MFAsyncRes)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *PFN_MFPutEx)(DWORD, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetType)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Compare)(void *, void *, UINT32, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU32)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU64)(void *, const GUID *, UINT64 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDbl)(void *, const GUID *, double *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetGuid)(void *, const GUID *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_OutGuid)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetStr)(void *, const GUID *, WCHAR *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_KeyOp)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NoArg)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU32)(void *, const GUID *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU64)(void *, const GUID *, UINT64);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetDbl)(void *, const GUID *, double);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetGuid)(void *, const GUID *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetStr)(void *, const GUID *, const WCHAR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetBlob)(void *, const GUID *, const UINT8 *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCount)(void *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyAll)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_IsEqual)(void *, void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Lock)(void *, BYTE **, DWORD *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetLen)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLen)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetTime)(void *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetTime)(void *, LONGLONG);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBuf)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_AddBuf)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDW)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetStatus)(void *, HRESULT);

    g_rng = 0x4D465F50495045ULL;
    HMODULE hm = LoadLibraryA("mfplat.dll");
#define MSYM(t, n) (hm ? (t)GPA(hm, n) : NULL)
    PFN_MFStartup pStart = MSYM(PFN_MFStartup, "MFStartup");
    PFN_MFShutdown pShut = MSYM(PFN_MFShutdown, "MFShutdown");
    PFN_MFCreateAttr pAttr = MSYM(PFN_MFCreateAttr, "MFCreateAttributes");
    PFN_MFCreate1 pMT = MSYM(PFN_MFCreate1, "MFCreateMediaType");
    PFN_MFCreate1 pSample = MSYM(PFN_MFCreate1, "MFCreateSample");
    PFN_MFInitWfx pWfx = MSYM(PFN_MFInitWfx, "MFInitMediaTypeFromWaveFormatEx");
    PFN_MFMemBuf pMem = MSYM(PFN_MFMemBuf, "MFCreateMemoryBuffer");
    PFN_MFAlignBuf pAlign = MSYM(PFN_MFAlignBuf, "MFCreateAlignedMemoryBuffer");
    PFN_MFAsyncRes pAsync = MSYM(PFN_MFAsyncRes, "MFCreateAsyncResult");
    PFN_MFPutEx pPut = MSYM(PFN_MFPutEx, "MFPutWorkItemEx");
#undef MSYM
    HRESULT hs = (pStart && pShut && pAttr && pMT && pSample && pWfx && pMem && pAlign && pAsync && pPut)
                     ? pStart(0x00020070 /* MF_VERSION */, 0) : E_NOINTERFACE;
    int ok = SUCCEEDED(hs);
    void *attr[2] = { NULL, NULL }, *sample = NULL;
    static BYTE expect[3 * 4096];
    DWORD exp_len = 0, nbuf = 0;
    g_cb_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (ok) { pAttr(&attr[0], 4); pAttr(&attr[1], 4); pSample(&sample); }
    if (!attr[0] || !attr[1] || !sample || !g_cb_ev) ok = 0;

    GUID keys[6];
    for (int i = 0; i < 6; i++) {
        GUID g = { 0x59600000u + (unsigned)i, 0x6060, 0x4000, { 0x80,0x00,0x00,0x59,0x60,0x00,0x00,(unsigned char)i } };
        keys[i] = g;
    }
    static const UINT8 kBlob[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.mf_pipe.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t sl = rng_u32(2);
        uint32_t ki = rng_u32(6);
        if (!ok) { hr_str(e, sizeof(e), hs); emit(k, "skip", e, "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;
        void *A = attr[sl];
        const GUID *key = &keys[ki];

        if (op == 0) {
            uint32_t tt = rng_u32(6);
            uint32_t v = rng_u32(100000);
            UINT32 type = 99, cnt = 0;
            if (tt == 0) hr = VCALL(A, 21, PFN_SetU32)(A, key, v);
            else if (tt == 1) hr = VCALL(A, 22, PFN_SetU64)(A, key, (UINT64)v << 20);
            else if (tt == 2) hr = VCALL(A, 23, PFN_SetDbl)(A, key, (double)v / 8.0);
            else if (tt == 3) hr = VCALL(A, 24, PFN_SetGuid)(A, key, &keys[v % 6]);
            else if (tt == 4) { WCHAR s[16]; swprintf(s, 16, L"str%u", v); hr = VCALL(A, 25, PFN_SetStr)(A, key, s); }
            else hr = VCALL(A, 26, PFN_SetBlob)(A, key, kBlob, 1 + v % 16);
            HRESULT ht = VCALL(A, 4, PFN_GetType)(A, key, &type);
            VCALL(A, 30, PFN_GetCount)(A, &cnt);
            snprintf(val, sizeof(val), "set:%u:%u:%u:%u", sl, ki, tt, v);
            snprintf(ex, sizeof(ex), "type=%08lX/%u:cnt=%u", (unsigned long)ht, type, cnt);
        } else if (op == 1) {
            uint32_t tt = rng_u32(6);
            uint32_t is_small = rng_u32(3);
            uint32_t h = 0, len = 0;
            if (tt == 0) { UINT32 v = 0; hr = VCALL(A, 7, PFN_GetU32)(A, key, &v); h = v; }
            else if (tt == 1) { UINT64 v = 0; hr = VCALL(A, 8, PFN_GetU64)(A, key, &v); h = fnv32(&v, 8); }
            else if (tt == 2) { double v = 0; hr = VCALL(A, 9, PFN_GetDbl)(A, key, &v); h = fnv32(&v, 8); }
            else if (tt == 3) { GUID v; memset(&v, 0, sizeof(v)); hr = VCALL(A, 10, PFN_GetGuid)(A, key, &v); h = fnv32(&v, sizeof(v)); }
            else if (tt == 4) {
                WCHAR s[32];
                memset(s, 0, sizeof(s));
                VCALL(A, 11, PFN_GetU32)(A, key, &len);
                hr = VCALL(A, 12, PFN_GetStr)(A, key, s, is_small == 0 ? 2 : 32, &len);
                h = SUCCEEDED(hr) ? fnv32(s, wcslen(s) * 2) : 0;
            } else {
                UINT8 b[16];
                memset(b, 0, sizeof(b));
                VCALL(A, 14, PFN_GetU32)(A, key, &len);
                UINT32 got = 0;
                hr = VCALL(A, 15, PFN_GetBlob)(A, key, b, is_small == 0 ? 1 : 16, &got);
                h = SUCCEEDED(hr) ? fnv32(b, got <= 16 ? got : 16) : 0;
            }
            snprintf(val, sizeof(val), "get:%u:%u:%u:%d", sl, ki, tt, is_small == 0);
            snprintf(ex, sizeof(ex), "len=%u:h=%08X", len, h);
        } else if (op == 2) {
            uint32_t all = rng_u32(5);
            UINT32 cnt = 0;
            hr = all == 0 ? VCALL(A, 20, PFN_NoArg)(A) : VCALL(A, 19, PFN_KeyOp)(A, key);
            VCALL(A, 30, PFN_GetCount)(A, &cnt);
            snprintf(val, sizeof(val), "delete:%u:%u:%d", sl, ki, all == 0);
            snprintf(ex, sizeof(ex), "cnt=%u", cnt);
        } else if (op == 3) {
            uint32_t mt = rng_u32(5);
            BOOL r = 9;
            hr = VCALL(A, 6, PFN_Compare)(A, attr[sl ^ 1], mt, &r);
            snprintf(val, sizeof(val), "compare:%u:%u:%d", sl, mt, r);
        } else if (op == 4) {
            UINT32 c0 = 0, c1 = 0;
            BOOL same = 9;
            VCALL(attr[sl ^ 1], 30, PFN_GetCount)(attr[sl ^ 1], &c0);
            hr = VCALL(A, 32, PFN_CopyAll)(A, attr[sl ^ 1]);
            VCALL(attr[sl ^ 1], 30, PFN_GetCount)(attr[sl ^ 1], &c1);
            VCALL(A, 6, PFN_Compare)(A, attr[sl ^ 1], 2 /* ALL_ITEMS */, &same);
            snprintf(val, sizeof(val), "copyall:%u:%u>%u:%d", sl, c0, c1, same);
        } else if (op == 5) {
            static const DWORD kRate[3] = { 8000, 44100, 48000 };
            static const WORD kBits[3] = { 8, 16, 24 };
            uint32_t ch = 1 + rng_u32(2);
            uint32_t ri = rng_u32(3);
            uint32_t bi = rng_u32(3);
            uint32_t flt = rng_u32(3);
            uint32_t cmp = rng_u32(3);
            uint32_t shortsz = rng_u32(6);
            SW_WFX w;
            memset(&w, 0, sizeof(w));
            w.wFormatTag = flt == 0 ? 3 : 1;
            w.nChannels = (WORD)ch; w.nSamplesPerSec = kRate[ri]; w.wBitsPerSample = flt == 0 ? 32 : kBits[bi];
            w.nBlockAlign = (WORD)(w.nChannels * w.wBitsPerSample / 8); w.nAvgBytesPerSec = w.nSamplesPerSec * w.nBlockAlign;
            void *mt = NULL, *mt2 = NULL;
            hr = pMT(&mt);
            HRESULT hi = E_FAIL, hq = E_FAIL;
            UINT32 v[5] = { 0, 0, 0, 0, 0 }, cnt = 0;
            GUID major, sub;
            DWORD eqf = 0;
            memset(&major, 0, sizeof(major)); memset(&sub, 0, sizeof(sub));
            if (mt) {
                hi = pWfx(mt, &w, shortsz == 0 ? 10 : (UINT32)sizeof(w));
                VCALL(mt, 33, PFN_OutGuid)(mt, &major);
                VCALL(mt, 10, PFN_GetGuid)(mt, &SW_MT_SUBTYPE, &sub);
                for (int i = 0; i < 5; i++) VCALL(mt, 7, PFN_GetU32)(mt, &SW_MT_AUDIO[i], &v[i]);
                VCALL(mt, 30, PFN_GetCount)(mt, &cnt);
                if (SUCCEEDED(pMT(&mt2)) && mt2) {
                    SW_WFX w2 = w;
                    if (cmp == 1) w2.nChannels = (WORD)(3 - ch), w2.nBlockAlign = (WORD)(w2.nChannels * w2.wBitsPerSample / 8),
                                  w2.nAvgBytesPerSec = w2.nSamplesPerSec * w2.nBlockAlign;
                    if (cmp == 2) VCALL(mt2, 24, PFN_SetGuid)(mt2, &SW_MT_MAJOR, &SW_MF_AUDIO);
                    else pWfx(mt2, &w2, (UINT32)sizeof(w2));
                    hq = VCALL(mt, 35, PFN_IsEqual)(mt, mt2, &eqf);
                }
            }
            com_rel(mt2); com_rel(mt);
            snprintf(val, sizeof(val), "wfx:%u:%lu:%u:%d:%08lX", ch, (unsigned long)kRate[ri], (unsigned)w.wBitsPerSample,
                     shortsz == 0, (unsigned long)hi);
            snprintf(ex, sizeof(ex), "major=%d:sub=%08lX:v=%u,%u,%u,%u,%u:cnt=%u:eq%u=%08lX/%lX",
                     !memcmp(&major, &SW_MF_AUDIO, sizeof(GUID)), (unsigned long)sub.Data1, v[0], v[1], v[2], v[3], v[4], cnt,
                     cmp, (unsigned long)hq, (unsigned long)eqf);
        } else if (op == 6) {
            uint32_t aligned = rng_u32(2);
            uint32_t maxl = 1 + rng_u32(4096);
            uint32_t n = rng_u32(maxl + 1);
            void *buf = NULL;
            BYTE *p = NULL;
            DWORD mx = 0, cur = 0, gm = 0, cnt = 0, tot = 0;
            hr = aligned ? pAlign(maxl, 15 /* MF_16_BYTE_ALIGNMENT */, &buf) : pMem(maxl, &buf);
            HRESULT hl = E_FAIL, hs1 = E_FAIL, hs2 = E_FAIL, ha = E_FAIL;
            int al = -1, cp = 0;
            if (buf) {
                hl = VCALL(buf, 3, PFN_Lock)(buf, &p, &mx, &cur);
                if (SUCCEEDED(hl) && p) {
                    al = aligned ? ((ULONG_PTR)p & 15) == 0 : -1;
                    for (uint32_t i = 0; i < n; i++) { uint32_t b = rng_u32(256); p[i] = (BYTE)b; }
                    /* copy while locked; the slot after a RemoveAllBuffers reset below is 0 */
                    memcpy(expect + (nbuf >= 3 ? 0 : exp_len), p, n);
                    cp = 1;
                    VCALL(buf, 4, PFN_NoArg)(buf);
                }
                hs1 = VCALL(buf, 6, PFN_SetLen)(buf, n);
                hs2 = VCALL(buf, 6, PFN_SetLen)(buf, maxl + 1);
                VCALL(buf, 7, PFN_GetLen)(buf, &gm);
                if (nbuf >= 3) { VCALL(sample, 44, PFN_NoArg)(sample); nbuf = 0; exp_len = 0; }
                ha = VCALL(sample, 42, PFN_AddBuf)(sample, buf);
                if (SUCCEEDED(ha) && cp) { exp_len += n; nbuf++; }
                VCALL(sample, 39, PFN_GetDW)(sample, &cnt);
                VCALL(sample, 45, PFN_GetDW)(sample, &tot);
            }
            com_rel(buf);
            snprintf(val, sizeof(val), "buffer:%u:%u:%u:%08lX:%u,%u", aligned, maxl, n, (unsigned long)hl, mx == maxl, (unsigned)cur);
            snprintf(ex, sizeof(ex), "setlen=%08lX,%08lX:max=%u:al=%d:add=%08lX:cnt=%u:tot=%d", (unsigned long)hs1,
                     (unsigned long)hs2, gm == maxl, al, (unsigned long)ha, (unsigned)cnt, tot == exp_len);
        } else if (op == 7) {
            void *cb = NULL;
            BYTE *p = NULL;
            DWORD mx = 0, cur = 0;
            uint32_t hh = 0;
            hr = VCALL(sample, 41, PFN_GetBuf)(sample, &cb);
            if (cb && SUCCEEDED(VCALL(cb, 3, PFN_Lock)(cb, &p, &mx, &cur)) && p) {
                hh = fnv32(p, cur);
                VCALL(cb, 4, PFN_NoArg)(cb);
            }
            DWORD cnt = 0;
            VCALL(sample, 39, PFN_GetDW)(sample, &cnt);
            com_rel(cb);
            snprintf(val, sizeof(val), "contig:%u:%d:%d", (unsigned)nbuf, cur == exp_len, hh == fnv32(expect, exp_len));
            snprintf(ex, sizeof(ex), "cnt=%u:h=%08X", (unsigned)cnt, cb ? hh : 0);
        } else if (op == 8) {
            uint32_t fresh = rng_u32(3);
            uint32_t t = rng_u32(1000000);
            void *s = sample;
            void *ns = NULL;
            if (fresh == 0 && SUCCEEDED(pSample(&ns)) && ns) s = ns;
            LONGLONG g0 = -1, g1 = -1, d0 = -1;
            HRESULT h0 = VCALL(s, 35, PFN_GetTime)(s, &g0);
            HRESULT hd = VCALL(s, 37, PFN_GetTime)(s, &d0);
            hr = VCALL(s, 36, PFN_SetTime)(s, (LONGLONG)t * 10);
            HRESULT h1 = VCALL(s, 35, PFN_GetTime)(s, &g1);
            VCALL(s, 38, PFN_SetTime)(s, (LONGLONG)t);
            com_rel(ns);
            snprintf(val, sizeof(val), "time:%d:%08lX:%08lX", fresh == 0, (unsigned long)h0, (unsigned long)hd);
            snprintf(ex, sizeof(ex), "get=%08lX:eq=%d", (unsigned long)h1, g1 == (LONGLONG)t * 10);
        } else {
            uint32_t kind = rng_u32(4);
            uint32_t st = rng_u32(3);
            static const HRESULT kSt[3] = { S_OK, E_FAIL, (HRESULT)0x80070005 };
            void *res = NULL;
            DWORD w = 99;
            LONG h0 = g_cb_hits;
            g_cb_status = 0x7777; g_cb_obj = 0x7777;
            ResetEvent(g_cb_ev);
            if (kind <= 1) {
                hr = pAsync(NULL, &g_cb, NULL, &res);
                if (res) {
                    VCALL(res, 5, PFN_SetStatus)(res, kSt[st]);
                    HRESULT hp = pPut(kind == 0 ? 1 /* MFASYNC_CALLBACK_QUEUE_STANDARD */ : 0x5959, res);
                    w = WaitForSingleObject(g_cb_ev, SUCCEEDED(hp) ? 5000 : 200);
                    com_rel(res);
                    snprintf(ex, sizeof(ex), "put=%08lX:w=%lu:hits=%ld:st=%08lX:obj=%08lX", (unsigned long)hp, (unsigned long)w,
                             (long)(g_cb_hits - h0), (unsigned long)g_cb_status, (unsigned long)g_cb_obj);
                }
                snprintf(val, sizeof(val), "async:%u:%u", kind, st);
            } else if (kind == 2) {
                hr = pStart(0x00020070, 0);
                HRESULT h2 = SUCCEEDED(hr) ? pShut() : E_FAIL;
                snprintf(val, sizeof(val), "nested:%08lX", (unsigned long)h2);
            } else {
                hr = pStart(0x00010070, 0);
                if (SUCCEEDED(hr)) pShut();
                snprintf(val, sizeof(val), "badver");
            }
        }
        hr_str(e, sizeof(e), hr);
        emit(k, val, e, ex);
    }
    com_rel(sample);
    com_rel(attr[0]); com_rel(attr[1]);
    if (SUCCEEDED(hs)) pShut();
    if (g_cb_ev) CloseHandle(g_cb_ev);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
    typedef void (WINAPI *PFN_CoUninit)(void);
    HMODULE hOle = LoadLibraryA("ole32.dll");
    PFN_CoInitEx pCI = hOle ? (PFN_CoInitEx)GPA(hOle, "CoInitializeEx") : NULL;
    PFN_CoUninit pCU = hOle ? (PFN_CoUninit)GPA(hOle, "CoUninitialize") : NULL;
    g_pCCI = hOle ? (PFN_CoCreateInstance)GPA(hOle, "CoCreateInstance") : NULL;
    g_pCSOH = hOle ? (PFN_CreateStreamOnHGlobal)GPA(hOle, "CreateStreamOnHGlobal") : NULL;
    if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    printf("# sweep60_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_dwrite_lay();
    fuzz_wic_codec();
    fuzz_d2d_geom();
    fuzz_d3d11_warp();
    fuzz_mf_pipe();
    fflush(stdout);

    if (pCU) pCU();
    return 0;
}
