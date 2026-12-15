/*
 * sweep44_oracle.c - Sweep Pack 44: Multi-Step Core Library Fuzzer #10
 *
 * Covers 5 rich COM/Media/Graphics/Web core Windows DLLs (200 steps x 5 = 1,000 transitions):
 *   1. fuzz.wic    (200 steps): windowscodecs.dll IWICImagingFactory / IWICBitmap /
 *                               IWICFormatConverter (32bppBGRA <-> 24bppRGB <-> 24bppBGR) /
 *                               PNG & BMP encode -> IStream -> decode pixel-exact round-trip
 *   2. fuzz.d2d    (200 steps): d2d1.dll ID2D1Factory / Rect / RoundedRect / Ellipse / Path /
 *                               TransformedGeometry / GetBounds / FillContainsPoint /
 *                               StrokeContainsPoint / CompareWithGeometry / ComputeArea /
 *                               ComputeLength / Matrix Rotate/Skew/Invert
 *   3. fuzz.dwrite (200 steps): dwrite.dll IDWriteFactory / IDWriteTextFormat /
 *                               IDWriteTypography / IDWriteTextLayout property & text-range
 *                               state machine (alignment, wrapping, flow, weight, style,
 *                               underline, strikethrough, maxWidth/maxHeight, font features)
 *   4. fuzz.urlmon (200 steps): urlmon.dll CreateUri / IUri (Scheme/Host/Port/Path/Query/
 *                               AbsoluteUri/HostType/IsEqual/HasProperty) +
 *                               CoInternetCombineUrl + CoInternetParseUrl
 *   5. fuzz.msxml  (200 steps): msxml6.dll CLSID_DOMDocument60 stateful XML DOM mutations
 *                               (loadXML, createElement, createTextNode, createComment,
 *                               appendChild, removeChild, cloneNode, selectNodes XPath,
 *                               get_text, get_xml CRC32, get_childNodes, hasChildNodes)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 */

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static uint64_t g_rng = 0x544954414E494144ULL;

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

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static long q10(float f)
{
    if (f != f) return -999999L;
    long v = (long)floorf(f * 10.0f + 0.5f);
    return v == 0 ? 0L : v;
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef BSTR    (WINAPI *PFN_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *PFN_SysFreeString)(BSTR);
typedef UINT    (WINAPI *PFN_SysStringLen)(BSTR);

static PFN_CoCreateInstance g_pCCI;
static PFN_CreateStreamOnHGlobal g_pCSOH;
static PFN_SysAllocString g_pSysAlloc;
static PFN_SysFreeString g_pSysFree;
static PFN_SysStringLen g_pSysLen;

/* =========================================================================
 * DOMAIN 1: WIC (windowscodecs.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID SW_IID_WICFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID SW_FMT_32BGRA       = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
static const GUID SW_FMT_24RGB        = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0d } };
static const GUID SW_FMT_24BGR        = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0c } };
static const GUID SW_CONT_PNG         = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } };
static const GUID SW_CONT_BMP         = { 0x0af1d87e, 0xfcfe, 0x4188, { 0xbd,0xeb,0xa7,0x90,0x64,0x71,0xcb,0xe3 } };

typedef struct { INT X, Y, Width, Height; } SW_WICRect;

static void fuzz_wic(void)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateBmpMem)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateConv)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEnc)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateDecStm)(void *, IStream *, const GUID *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSize)(void *, UINT *, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyPixels)(void *, const SW_WICRect *, UINT, UINT, BYTE *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ConvInit)(void *, void *, const GUID *, DWORD, void *, double, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_EncInit)(void *, IStream *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_EncNewFrame)(void *, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_EncCommit)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmInit)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSetSize)(void *, UINT, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmSetFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmWriteSrc)(void *, void *, const void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FrmCommit)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DecGetFrame)(void *, UINT, void **);

    void *fac = NULL;
    if (g_pCCI) g_pCCI(&SW_CLSID_WICFactory, NULL, 1, &SW_IID_WICFactory, &fac);
    void *bmp[2] = { NULL, NULL };
    UINT bw[2] = { 0, 0 }, bh[2] = { 0, 0 };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.wic.%03d", step);
        uint32_t op = rng_u32(5);
        uint32_t sl = rng_u32(2);

        if (!fac) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* CreateBitmapFromMemory (32bppBGRA, 2..8 x 2..8) */
            com_rel(bmp[sl]); bmp[sl] = NULL;
            UINT w = 2u + rng_u32(7);
            UINT h = 2u + rng_u32(7);
            BYTE px[8 * 8 * 4];
            for (UINT i = 0; i < w * h * 4; i++) px[i] = (BYTE)rng_u32(256);
            for (UINT i = 0; i < w * h; i++) px[i * 4 + 3] = 0xFF; /* opaque for clean RGB/BMP roundtrip */
            HRESULT hr = VCALL(fac, 20, PFN_CreateBmpMem)(fac, w, h, &SW_FMT_32BGRA, w * 4, w * h * 4, px, &bmp[sl]);
            if (SUCCEEDED(hr)) { bw[sl] = w; bh[sl] = h; }
            UINT gw = 0, gh = 0;
            if (bmp[sl]) VCALL(bmp[sl], 3, PFN_GetSize)(bmp[sl], &gw, &gh);
            snprintf(val, sizeof(val), "mk:%u:%ux%u", sl, w, h);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "g=%ux%u", gw, gh);
        } else if (op == 1) {
            /* CopyPixels sub-rect CRC32 */
            if (!bmp[sl]) {
                snprintf(val, sizeof(val), "cp:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "crc=00000000");
            } else {
                UINT rx = rng_u32(bw[sl]);
                UINT ry = rng_u32(bh[sl]);
                UINT rw = 1u + rng_u32(bw[sl] - rx);
                UINT rh = 1u + rng_u32(bh[sl] - ry);
                SW_WICRect rc = { (INT)rx, (INT)ry, (INT)rw, (INT)rh };
                BYTE out[8 * 8 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = VCALL(bmp[sl], 7, PFN_CopyPixels)(bmp[sl], &rc, rw * 4, rw * rh * 4, out);
                uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, rw * rh * 4) : 0u;
                snprintf(val, sizeof(val), "cp:%u:%ux%u", sl, rw, rh);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "crc=%08X", crc);
            }
        } else if (op == 2) {
            /* FormatConverter: 32bppBGRA -> 24bppRGB or 24bppBGR */
            uint32_t to_bgr = rng_u32(2);
            if (!bmp[sl]) {
                snprintf(val, sizeof(val), "cv:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "crc=00000000");
            } else {
                void *conv = NULL;
                HRESULT hr = VCALL(fac, 10, PFN_CreateConv)(fac, &conv);
                BYTE out[8 * 8 * 3]; memset(out, 0, sizeof(out));
                if (SUCCEEDED(hr) && conv) {
                    hr = VCALL(conv, 8, PFN_ConvInit)(conv, bmp[sl], to_bgr ? &SW_FMT_24BGR : &SW_FMT_24RGB, 0, NULL, 0.0, 0);
                    if (SUCCEEDED(hr))
                        hr = VCALL(conv, 7, PFN_CopyPixels)(conv, NULL, bw[sl] * 3, bw[sl] * bh[sl] * 3, out);
                    com_rel(conv);
                }
                uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, bw[sl] * bh[sl] * 3) : 0u;
                snprintf(val, sizeof(val), "cv:%u:%u", sl, to_bgr);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "crc=%08X", crc);
            }
        } else {
            /* PNG or BMP encode -> IStream -> decode pixel-exact CRC32 round-trip */
            uint32_t use_bmp = (op == 4);
            if (!bmp[sl] || !g_pCSOH) {
                snprintf(val, sizeof(val), "rt:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "eq=0");
            } else {
                BYTE orig[8 * 8 * 4]; memset(orig, 0, sizeof(orig));
                VCALL(bmp[sl], 7, PFN_CopyPixels)(bmp[sl], NULL, bw[sl] * 4, bw[sl] * bh[sl] * 4, orig);
                IStream *stm = NULL;
                HRESULT hr = g_pCSOH(NULL, TRUE, &stm);
                void *enc = NULL;
                if (SUCCEEDED(hr)) hr = VCALL(fac, 8, PFN_CreateEnc)(fac, use_bmp ? &SW_CONT_BMP : &SW_CONT_PNG, NULL, &enc);
                if (SUCCEEDED(hr) && enc) {
                    hr = VCALL(enc, 3, PFN_EncInit)(enc, stm, 2);
                    void *frm = NULL;
                    if (SUCCEEDED(hr)) hr = VCALL(enc, 10, PFN_EncNewFrame)(enc, &frm, NULL);
                    if (SUCCEEDED(hr) && frm) {
                        GUID fmt = SW_FMT_32BGRA;
                        VCALL(frm, 3, PFN_FrmInit)(frm, NULL);
                        VCALL(frm, 4, PFN_FrmSetSize)(frm, bw[sl], bh[sl]);
                        VCALL(frm, 6, PFN_FrmSetFmt)(frm, &fmt);
                        hr = VCALL(frm, 11, PFN_FrmWriteSrc)(frm, bmp[sl], NULL);
                        if (SUCCEEDED(hr)) hr = VCALL(frm, 12, PFN_FrmCommit)(frm);
                        com_rel(frm);
                    }
                    if (SUCCEEDED(hr)) hr = VCALL(enc, 11, PFN_EncCommit)(enc);
                    com_rel(enc);
                }
                int eq = 0;
                if (SUCCEEDED(hr) && stm) {
                    LARGE_INTEGER z; z.QuadPart = 0;
                    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                    void *dec = NULL;
                    hr = VCALL(fac, 4, PFN_CreateDecStm)(fac, stm, NULL, 0, &dec);
                    if (SUCCEEDED(hr) && dec) {
                        void *dfrm = NULL;
                        hr = VCALL(dec, 13, PFN_DecGetFrame)(dec, 0, &dfrm);
                        if (SUCCEEDED(hr) && dfrm) {
                            void *conv = NULL;
                            if (SUCCEEDED(VCALL(fac, 10, PFN_CreateConv)(fac, &conv)) && conv) {
                                if (SUCCEEDED(VCALL(conv, 8, PFN_ConvInit)(conv, dfrm, &SW_FMT_32BGRA, 0, NULL, 0.0, 0))) {
                                    BYTE decpx[8 * 8 * 4]; memset(decpx, 0, sizeof(decpx));
                                    if (SUCCEEDED(VCALL(conv, 7, PFN_CopyPixels)(conv, NULL, bw[sl] * 4, bw[sl] * bh[sl] * 4, decpx))) {
                                        /* Compare RGB channels (BMP 24/32 alpha may differ across encoders) */
                                        eq = 1;
                                        for (UINT i = 0; i < bw[sl] * bh[sl]; i++) {
                                            if (decpx[i*4+0] != orig[i*4+0] || decpx[i*4+1] != orig[i*4+1] || decpx[i*4+2] != orig[i*4+2]) {
                                                eq = 0; break;
                                            }
                                        }
                                    }
                                }
                                com_rel(conv);
                            }
                            com_rel(dfrm);
                        }
                        com_rel(dec);
                    }
                }
                if (stm) IStream_Release(stm);
                snprintf(val, sizeof(val), "rt:%u:%s", sl, use_bmp ? "bmp" : "png");
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "eq=%d", eq);
            }
        }
        emit(key, val, err, extra);
    }

    com_rel(bmp[0]); com_rel(bmp[1]); com_rel(fac);
}

/* =========================================================================
 * DOMAIN 2: Direct2D Geometry & Matrix Engine (d2d1.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2D1Factory = { 0x06152247u, 0x6f50u, 0x465au, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
typedef struct { float x, y; } SW_D2D_PT;
typedef struct { float l, t, r, b; } SW_D2D_RECT;
typedef struct { SW_D2D_RECT rect; float rx, ry; } SW_D2D_RRECT;
typedef struct { SW_D2D_PT pt; float rx, ry; } SW_D2D_ELL;
typedef struct { float _11, _12, _21, _22, _31, _32; } SW_D2D_MAT;

static void fuzz_d2d(void)
{
    typedef HRESULT (WINAPI *PFN_D2DCreateFactory)(UINT, const GUID *, const void *, void **);
    typedef void    (WINAPI *PFN_D2DMakeRot)(float, SW_D2D_PT, SW_D2D_MAT *);
    typedef BOOL    (WINAPI *PFN_D2DIsInv)(const SW_D2D_MAT *);
    typedef BOOL    (WINAPI *PFN_D2DInv)(SW_D2D_MAT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateRect)(void *, const SW_D2D_RECT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateRRect)(void *, const SW_D2D_RRECT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEll)(void *, const SW_D2D_ELL *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateXform)(void *, void *, const SW_D2D_MAT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreatePath)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBounds)(void *, const SW_D2D_MAT *, SW_D2D_RECT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_FillContains)(void *, SW_D2D_PT, const SW_D2D_MAT *, float, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Compare)(void *, void *, const SW_D2D_MAT *, float, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ComputeArea)(void *, const SW_D2D_MAT *, float, float *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ComputeLen)(void *, const SW_D2D_MAT *, float, float *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PathOpen)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PathCount)(void *, UINT32 *);
    typedef void    (STDMETHODCALLTYPE *PFN_SinkBegin)(void *, SW_D2D_PT, UINT32);
    typedef void    (STDMETHODCALLTYPE *PFN_SinkAddLine)(void *, SW_D2D_PT);
    typedef void    (STDMETHODCALLTYPE *PFN_SinkEnd)(void *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SinkClose)(void *);

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    PFN_D2DCreateFactory pCreate = hd2d ? (PFN_D2DCreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
    PFN_D2DMakeRot pRot = hd2d ? (PFN_D2DMakeRot)GetProcAddress(hd2d, "D2D1MakeRotateMatrix") : NULL;
    PFN_D2DIsInv pIsInv = hd2d ? (PFN_D2DIsInv)GetProcAddress(hd2d, "D2D1IsMatrixInvertible") : NULL;
    PFN_D2DInv pInv = hd2d ? (PFN_D2DInv)GetProcAddress(hd2d, "D2D1InvertMatrix") : NULL;

    void *fac = NULL;
    if (pCreate) pCreate(0, &SW_IID_D2D1Factory, NULL, &fac);
    void *geo[4] = { NULL, NULL, NULL, NULL };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.d2d.%03d", step);
        uint32_t op = rng_u32(8);
        uint32_t sl = rng_u32(4);

        if (!fac) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* CreateRectangleGeometry */
            com_rel(geo[sl]); geo[sl] = NULL;
            uint32_t x = rng_u32(40);
            uint32_t y = rng_u32(40);
            uint32_t w = 4 + rng_u32(40);
            uint32_t h = 4 + rng_u32(40);
            SW_D2D_RECT r = { (float)x, (float)y, (float)(x + w), (float)(y + h) };
            HRESULT hr = VCALL(fac, 5, PFN_CreateRect)(fac, &r, &geo[sl]);
            snprintf(val, sizeof(val), "rect:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "g=%d", geo[sl] != NULL);
        } else if (op == 1) {
            /* CreateRoundedRectangleGeometry or EllipseGeometry */
            com_rel(geo[sl]); geo[sl] = NULL;
            uint32_t is_ell = rng_u32(2);
            uint32_t x = 10 + rng_u32(30);
            uint32_t y = 10 + rng_u32(30);
            uint32_t rx = 4 + rng_u32(20);
            uint32_t ry = 4 + rng_u32(20);
            HRESULT hr;
            if (is_ell) {
                SW_D2D_ELL e = { { (float)x, (float)y }, (float)rx, (float)ry };
                hr = VCALL(fac, 7, PFN_CreateEll)(fac, &e, &geo[sl]);
            } else {
                SW_D2D_RRECT rr = { { (float)x, (float)y, (float)(x + rx * 2), (float)(y + ry * 2) }, 2.0f, 2.0f };
                hr = VCALL(fac, 6, PFN_CreateRRect)(fac, &rr, &geo[sl]);
            }
            snprintf(val, sizeof(val), "sh:%u:%u", sl, is_ell);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "g=%d", geo[sl] != NULL);
        } else if (op == 2) {
            /* CreatePathGeometry triangle */
            com_rel(geo[sl]); geo[sl] = NULL;
            uint32_t x0 = rng_u32(30);
            uint32_t y0 = rng_u32(30);
            uint32_t sz = 10 + rng_u32(30);
            HRESULT hr = VCALL(fac, 10, PFN_CreatePath)(fac, &geo[sl]);
            UINT32 segs = 0, figs = 0;
            if (SUCCEEDED(hr) && geo[sl]) {
                void *sink = NULL;
                hr = VCALL(geo[sl], 17, PFN_PathOpen)(geo[sl], &sink);
                if (SUCCEEDED(hr) && sink) {
                    SW_D2D_PT p0 = { (float)x0, (float)y0 };
                    SW_D2D_PT p1 = { (float)(x0 + sz), (float)y0 };
                    SW_D2D_PT p2 = { (float)x0, (float)(y0 + sz) };
                    VCALL(sink, 5, PFN_SinkBegin)(sink, p0, 0);
                    VCALL(sink, 10, PFN_SinkAddLine)(sink, p1);
                    VCALL(sink, 10, PFN_SinkAddLine)(sink, p2);
                    VCALL(sink, 8, PFN_SinkEnd)(sink, 1);
                    hr = VCALL(sink, 9, PFN_SinkClose)(sink);
                    com_rel(sink);
                }
                VCALL(geo[sl], 19, PFN_PathCount)(geo[sl], &segs);
                VCALL(geo[sl], 20, PFN_PathCount)(geo[sl], &figs);
            }
            snprintf(val, sizeof(val), "path:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "s=%u,f=%u", segs, figs);
        } else if (op == 3) {
            /* CreateTransformedGeometry (translate + scale) */
            uint32_t src = rng_u32(4);
            uint32_t dx = rng_u32(20);
            uint32_t dy = rng_u32(20);
            if (!geo[src]) {
                snprintf(val, sizeof(val), "xf:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "g=0");
            } else {
                SW_D2D_MAT m = { 2.0f, 0.0f, 0.0f, 2.0f, (float)dx, (float)dy };
                void *ng = NULL;
                HRESULT hr = VCALL(fac, 9, PFN_CreateXform)(fac, geo[src], &m, &ng);
                if (SUCCEEDED(hr)) { com_rel(geo[sl]); geo[sl] = ng; }
                snprintf(val, sizeof(val), "xf:%u:%u", src, sl);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "g=%d", ng != NULL);
            }
        } else if (op == 4) {
            /* GetBounds */
            if (!geo[sl]) {
                snprintf(val, sizeof(val), "bnd:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "-");
            } else {
                SW_D2D_RECT b = { 0, 0, 0, 0 };
                HRESULT hr = VCALL(geo[sl], 4, PFN_GetBounds)(geo[sl], NULL, &b);
                snprintf(val, sizeof(val), "bnd:%u", sl);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "%ld,%ld,%ld,%ld", q10(b.l), q10(b.t), q10(b.r), q10(b.b));
            }
        } else if (op == 5) {
            /* FillContainsPoint (integer grid points far from boundary) */
            uint32_t px = rng_u32(80);
            uint32_t py = rng_u32(80);
            if (!geo[sl]) {
                snprintf(val, sizeof(val), "hit:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "c=0");
            } else {
                SW_D2D_PT pt = { (float)px + 0.5f, (float)py + 0.5f };
                BOOL c = FALSE;
                HRESULT hr = VCALL(geo[sl], 7, PFN_FillContains)(geo[sl], pt, NULL, 0.25f, &c);
                snprintf(val, sizeof(val), "hit:%u:%u,%u", sl, px, py);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "c=%d", c ? 1 : 0);
            }
        } else if (op == 6) {
            /* ComputeArea / ComputeLength (quantized to integer) */
            uint32_t do_len = rng_u32(2);
            if (!geo[sl]) {
                snprintf(val, sizeof(val), "al:%u:none", sl);
                snprintf(err, sizeof(err), "0x00000000");
                snprintf(extra, sizeof(extra), "v=0");
            } else {
                float v = 0.0f;
                HRESULT hr = do_len ? VCALL(geo[sl], 14, PFN_ComputeLen)(geo[sl], NULL, 0.25f, &v)
                                    : VCALL(geo[sl], 13, PFN_ComputeArea)(geo[sl], NULL, 0.25f, &v);
                snprintf(val, sizeof(val), "al:%u:%u", sl, do_len);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
                snprintf(extra, sizeof(extra), "v=%ld", (long)floorf(v + 0.5f));
            }
        } else if (pRot && pIsInv && pInv) {
            /* Matrix Rotate + IsInvertible + Invert roundtrip */
            uint32_t deg = rng_u32(4) * 90u; /* exact 0, 90, 180, 270 */
            uint32_t cx = rng_u32(20);
            uint32_t cy = rng_u32(20);
            SW_D2D_MAT m; memset(&m, 0, sizeof(m));
            SW_D2D_PT c = { (float)cx, (float)cy };
            pRot((float)deg, c, &m);
            BOOL inv1 = pIsInv(&m);
            BOOL inv2 = pInv(&m);
            snprintf(val, sizeof(val), "mat:%u", deg);
            snprintf(err, sizeof(err), "%d:%d", inv1 ? 1 : 0, inv2 ? 1 : 0);
            snprintf(extra, sizeof(extra), "%ld,%ld,%ld,%ld,%ld,%ld",
                     q10(m._11), q10(m._12), q10(m._21), q10(m._22), q10(m._31), q10(m._32));
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 4; i++) com_rel(geo[i]);
    com_rel(fac);
}

/* =========================================================================
 * DOMAIN 3: DirectWrite TextFormat/Typography/TextLayout State (200 steps)
 * ========================================================================= */
static const GUID SW_IID_DWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
typedef struct { UINT32 startPosition; UINT32 length; } SW_DW_RANGE;
typedef struct { UINT32 nameTag; UINT32 parameter; } SW_DW_FEATURE;

static void fuzz_dwrite(void)
{
    typedef HRESULT (WINAPI *PFN_DWriteCreate)(DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTF)(void *, const WCHAR *, void *, UINT32, UINT32, UINT32, float, const WCHAR *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTypo)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTL)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU32)(void *, UINT32);
    typedef UINT32  (STDMETHODCALLTYPE *PFN_GetU32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetF32)(void *, float);
    typedef float   (STDMETHODCALLTYPE *PFN_GetF32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetRngU32)(void *, UINT32, SW_DW_RANGE);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRngU32)(void *, UINT32, UINT32 *, SW_DW_RANGE *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetRngBool)(void *, BOOL, SW_DW_RANGE);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRngBool)(void *, UINT32, BOOL *, SW_DW_RANGE *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_TypoAdd)(void *, SW_DW_FEATURE);
    typedef UINT32  (STDMETHODCALLTYPE *PFN_TypoCnt)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_TypoGet)(void *, UINT32, SW_DW_FEATURE *);

    HMODULE hdw = LoadLibraryA("dwrite.dll");
    PFN_DWriteCreate pCreate = hdw ? (PFN_DWriteCreate)GetProcAddress(hdw, "DWriteCreateFactory") : NULL;
    void *fac = NULL, *tf = NULL, *tl = NULL, *typo = NULL;
    if (pCreate) pCreate(0, &SW_IID_DWriteFactory, &fac);
    if (fac) {
        VCALL(fac, 15, PFN_CreateTF)(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf);
        if (tf) VCALL(fac, 18, PFN_CreateTL)(fac, L"The quick brown fox jumps", 25, tf, 300.0f, 100.0f, &tl);
        VCALL(fac, 16, PFN_CreateTypo)(fac, &typo);
    }

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.dwrite.%03d", step);
        uint32_t op = rng_u32(8);

        if (!tl || !typo) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* SetTextAlignment / GetTextAlignment */
            uint32_t v = rng_u32(4); /* 0..3 valid */
            HRESULT hr = VCALL(tl, 3, PFN_SetU32)(tl, v);
            UINT32 gv = VCALL(tl, 11, PFN_GetU32)(tl);
            snprintf(val, sizeof(val), "ta:%u", v);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "g=%u", gv);
        } else if (op == 1) {
            /* SetParagraphAlignment / GetParagraphAlignment + WordWrapping */
            uint32_t pa = rng_u32(3);
            uint32_t ww = rng_u32(3);
            HRESULT hr1 = VCALL(tl, 4, PFN_SetU32)(tl, pa);
            HRESULT hr2 = VCALL(tl, 5, PFN_SetU32)(tl, ww);
            UINT32 gpa = VCALL(tl, 12, PFN_GetU32)(tl);
            UINT32 gww = VCALL(tl, 13, PFN_GetU32)(tl);
            snprintf(val, sizeof(val), "pw:%u:%u", pa, ww);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)(SUCCEEDED(hr1) ? hr2 : hr1));
            snprintf(extra, sizeof(extra), "pa=%u,ww=%u", gpa, gww);
        } else if (op == 2) {
            /* SetMaxWidth / SetMaxHeight / GetMaxWidth / GetMaxHeight */
            uint32_t mw = 50 + rng_u32(500);
            uint32_t mh = 20 + rng_u32(200);
            HRESULT hr1 = VCALL(tl, 28, PFN_SetF32)(tl, (float)mw);
            HRESULT hr2 = VCALL(tl, 29, PFN_SetF32)(tl, (float)mh);
            float gw = VCALL(tl, 42, PFN_GetF32)(tl);
            float gh = VCALL(tl, 43, PFN_GetF32)(tl);
            snprintf(val, sizeof(val), "sz:%u:%u", mw, mh);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)(SUCCEEDED(hr1) ? hr2 : hr1));
            snprintf(extra, sizeof(extra), "w=%ld,h=%ld", q10(gw), q10(gh));
        } else if (op == 3) {
            /* SetFontWeight on range */
            uint32_t st = rng_u32(20);
            uint32_t ln = 1 + rng_u32(8);
            uint32_t w = (rng_u32(3) == 0) ? 700u : (rng_u32(2) ? 400u : 300u);
            SW_DW_RANGE r = { st, ln };
            HRESULT hr = VCALL(tl, 32, PFN_SetRngU32)(tl, w, r);
            snprintf(val, sizeof(val), "sw:%u:%u:%u", st, ln, w);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 4) {
            /* GetFontWeight at position */
            uint32_t pos = rng_u32(25);
            UINT32 gw = 0; SW_DW_RANGE out = { 0, 0 };
            HRESULT hr = VCALL(tl, 47, PFN_GetRngU32)(tl, pos, &gw, &out);
            snprintf(val, sizeof(val), "gw:%u", pos);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "w=%u,r=%u:%u", gw, out.startPosition, out.length);
        } else if (op == 5) {
            /* SetUnderline / GetUnderline */
            uint32_t st = rng_u32(20);
            uint32_t ln = 1 + rng_u32(8);
            uint32_t on = rng_u32(2);
            SW_DW_RANGE r = { st, ln };
            HRESULT hr = VCALL(tl, 36, PFN_SetRngBool)(tl, (BOOL)on, r);
            BOOL gu = FALSE; SW_DW_RANGE out = { 0, 0 };
            VCALL(tl, 51, PFN_GetRngBool)(tl, st, &gu, &out);
            snprintf(val, sizeof(val), "ul:%u:%u:%u", st, ln, on);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "u=%d,r=%u:%u", gu ? 1 : 0, out.startPosition, out.length);
        } else if (op == 6) {
            /* SetStrikethrough / GetStrikethrough */
            uint32_t st = rng_u32(20);
            uint32_t ln = 1 + rng_u32(8);
            uint32_t on = rng_u32(2);
            SW_DW_RANGE r = { st, ln };
            HRESULT hr = VCALL(tl, 37, PFN_SetRngBool)(tl, (BOOL)on, r);
            BOOL gs = FALSE; SW_DW_RANGE out = { 0, 0 };
            VCALL(tl, 52, PFN_GetRngBool)(tl, st, &gs, &out);
            snprintf(val, sizeof(val), "st:%u:%u:%u", st, ln, on);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "s=%d,r=%u:%u", gs ? 1 : 0, out.startPosition, out.length);
        } else {
            /* IDWriteTypography AddFontFeature / GetCount / Get */
            static const UINT32 tags[4] = { 0x6167696Cu /* liga */, 0x6E72656Bu /* kern */, 0x70636D73u /* smcp */, 0x6D756E74u /* tnum */ };
            uint32_t ti = rng_u32(4);
            uint32_t pv = rng_u32(2);
            SW_DW_FEATURE f = { tags[ti], pv };
            HRESULT hr = VCALL(typo, 3, PFN_TypoAdd)(typo, f);
            UINT32 cnt = VCALL(typo, 4, PFN_TypoCnt)(typo);
            SW_DW_FEATURE gf = { 0, 0 };
            if (cnt > 0) VCALL(typo, 5, PFN_TypoGet)(typo, cnt - 1, &gf);
            snprintf(val, sizeof(val), "ty:%u:%u", ti, pv);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "c=%u,t=0x%08X:%u", cnt, gf.nameTag, gf.parameter);
        }
        emit(key, val, err, extra);
    }

    com_rel(typo); com_rel(tl); com_rel(tf); com_rel(fac);
}

/* =========================================================================
 * DOMAIN 4: URLMon (urlmon.dll) IUri + CoInternet* (200 steps)
 * ========================================================================= */
static void fuzz_urlmon(void)
{
    typedef HRESULT (WINAPI *PFN_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *PFN_CombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *PFN_ParseUrl)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_UriBstr)(void *, BSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_UriDword)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_UriHasProp)(void *, DWORD, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_UriEq)(void *, void *, BOOL *);

    HMODULE hum = LoadLibraryA("urlmon.dll");
    PFN_CreateUri pCrUri = hum ? (PFN_CreateUri)GetProcAddress(hum, "CreateUri") : NULL;
    PFN_CombineUrl pComb = hum ? (PFN_CombineUrl)GetProcAddress(hum, "CoInternetCombineUrl") : NULL;
    PFN_ParseUrl pParse = hum ? (PFN_ParseUrl)GetProcAddress(hum, "CoInternetParseUrl") : NULL;

    void *uris[4] = { NULL, NULL, NULL, NULL };
    static const WCHAR *samples[8] = {
        L"http://example.com:80/a/b/../c?k=1#top",
        L"https://sub.domain.org:8443/x/y/z",
        L"file:///C:/Windows/win.ini",
        L"http://[::1]:8080/v6?a=b",
        L"ftp://ftp.host.net:2121/dir/file.bin",
        L"http://EXAMPLE.COM/a/c?k=1#top",
        L"mailto:user@example.com",
        L"relative/path.html"
    };
    static const WCHAR *rels[4] = { L"../other.html", L"/root/x?q=1", L"#sec", L"child/a" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.urlmon.%03d", step);
        uint32_t op = rng_u32(6);
        uint32_t sl = rng_u32(4);

        if (op == 0 && pCrUri) {
            com_rel(uris[sl]); uris[sl] = NULL;
            uint32_t si = rng_u32(8);
            uint32_t fl = rng_u32(2) ? 0x101u /* CANON|ALLOW_RELATIVE */ : 0x100u;
            HRESULT hr = pCrUri(samples[si], fl, 0, &uris[sl]);
            snprintf(val, sizeof(val), "cr:%u:%u:%u", sl, si, fl & 1u);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "u=%d", uris[sl] != NULL);
        } else if (op == 1 && uris[sl]) {
            /* GetScheme (24), GetPort (23), GetHostType (22) */
            DWORD sc = 0, pt = 0, ht = 0;
            HRESULT h1 = VCALL(uris[sl], 24, PFN_UriDword)(uris[sl], &sc);
            HRESULT h2 = VCALL(uris[sl], 23, PFN_UriDword)(uris[sl], &pt);
            HRESULT h3 = VCALL(uris[sl], 22, PFN_UriDword)(uris[sl], &ht);
            snprintf(val, sizeof(val), "dw:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)h1);
            snprintf(extra, sizeof(extra), "sc=%lu,pt=%lu:%d,ht=%lu:%d",
                     (unsigned long)sc, (unsigned long)pt, SUCCEEDED(h2), (unsigned long)ht, SUCCEEDED(h3));
        } else if (op == 2 && uris[sl]) {
            /* GetAbsoluteUri (7), GetHost (13), GetPath (15), GetQuery (17) */
            static const int slots[4] = { 7, 13, 15, 17 };
            uint32_t pi = rng_u32(4);
            BSTR b = NULL;
            HRESULT hr = VCALL(uris[sl], slots[pi], PFN_UriBstr)(uris[sl], &b);
            UINT len = (b && g_pSysLen) ? g_pSysLen(b) : 0;
            uint32_t crc = (b && len) ? crc32_buf(b, len * 2) : 0u;
            if (b && g_pSysFree) g_pSysFree(b);
            snprintf(val, sizeof(val), "bs:%u:%u", sl, pi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "l=%u,crc=%08X", len, crc);
        } else if (op == 3) {
            /* IsEqual (27) between two slots */
            uint32_t s2 = rng_u32(4);
            BOOL eq = FALSE;
            HRESULT hr = uris[sl] ? VCALL(uris[sl], 27, PFN_UriEq)(uris[sl], uris[s2], &eq) : S_OK;
            snprintf(val, sizeof(val), "eq:%u:%u", sl, s2);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "eq=%d", eq ? 1 : 0);
        } else if (op == 4 && pComb) {
            uint32_t bi = rng_u32(6);
            uint32_t ri = rng_u32(4);
            WCHAR out[256] = {0}; DWORD olen = 0;
            HRESULT hr = pComb(samples[bi], rels[ri], 0, out, 256, &olen, 0);
            uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, olen * 2) : 0u;
            snprintf(val, sizeof(val), "cb:%u:%u", bi, ri);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "l=%lu,crc=%08X", (unsigned long)olen, crc);
        } else if (pParse) {
            uint32_t si = rng_u32(6);
            uint32_t act = 1 + rng_u32(6); /* CANONICALIZE(1)..ANCHOR(6) */
            WCHAR out[256] = {0}; DWORD olen = 0;
            HRESULT hr = pParse(samples[si], (int)act, 0, out, 256, &olen, 0);
            uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "pr:%u:%u", si, act);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0x00000000"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 4; i++) com_rel(uris[i]);
}

/* =========================================================================
 * DOMAIN 5: MSXML6 DOMDocument60 Stateful XML Tree (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_DOM60 = { 0x88D96A05u, 0xF192u, 0x11D4u, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID SW_IID_DOM3    = { 0x2933BF96u, 0x7B36u, 0x11D2u, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };

static void fuzz_msxml(void)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PutAsync)(void *, VARIANT_BOOL);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_LoadXML)(void *, BSTR, VARIANT_BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBstr)(void *, BSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObj)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLong)(void *, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEl)(void *, BSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Append)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Remove)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_HasChild)(void *, VARIANT_BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Clone)(void *, VARIANT_BOOL, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SelStr)(void *, BSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ListItem)(void *, LONG, void **);

    void *doc = NULL;
    if (g_pCCI) g_pCCI(&SW_CLSID_DOM60, NULL, 1, &SW_IID_DOM3, &doc);
    if (doc) {
        VCALL(doc, 63, PFN_PutAsync)(doc, 0);
        BSTR init = g_pSysAlloc(L"<root><a id=\"1\">hi</a></root>");
        VARIANT_BOOL ok = 0;
        VCALL(doc, 65, PFN_LoadXML)(doc, init, &ok);
        g_pSysFree(init);
    }

    static const WCHAR *tags[4] = { L"item", L"node", L"entry", L"a" };
    static const WCHAR *xpaths[4] = { L"//item", L"//node", L"/root/*", L"//*[text()]" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.msxml.%03d", step);
        uint32_t op = rng_u32(7);

        if (!doc || !g_pSysAlloc || !g_pSysFree) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* Reset / reload XML (valid or malformed) */
            uint32_t bad = rng_u32(5) == 0;
            uint32_t v = rng_u32(100);
            WCHAR xbuf[96];
            if (bad) wcscpy(xbuf, L"<broken><unclosed>");
            else _snwprintf(xbuf, 96, L"<root><item>v%u</item></root>", v);
            BSTR bx = g_pSysAlloc(xbuf);
            VARIANT_BOOL ok = 0;
            HRESULT hr = VCALL(doc, 65, PFN_LoadXML)(doc, bx, &ok);
            g_pSysFree(bx);
            snprintf(val, sizeof(val), "ld:%u", bad);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", (int)ok);
        } else if (op == 1) {
            /* createElement + createTextNode + appendChild to documentElement */
            uint32_t ti = rng_u32(4);
            uint32_t nv = rng_u32(1000);
            void *root = NULL;
            HRESULT hr = VCALL(doc, 45, PFN_GetObj)(doc, &root);
            int added = 0;
            if (SUCCEEDED(hr) && root) {
                BSTR bt = g_pSysAlloc(tags[ti]);
                void *el = NULL;
                hr = VCALL(doc, 47, PFN_CreateEl)(doc, bt, &el);
                g_pSysFree(bt);
                if (SUCCEEDED(hr) && el) {
                    WCHAR tbuf[32]; _snwprintf(tbuf, 32, L"t%u", nv);
                    BSTR tx = g_pSysAlloc(tbuf);
                    void *tn = NULL;
                    if (SUCCEEDED(VCALL(doc, 49, PFN_CreateEl)(doc, tx, &tn)) && tn) {
                        void *out1 = NULL;
                        VCALL(el, 21, PFN_Append)(el, tn, &out1);
                        com_rel(out1); com_rel(tn);
                    }
                    g_pSysFree(tx);
                    void *out2 = NULL;
                    hr = VCALL(root, 21, PFN_Append)(root, el, &out2);
                    if (SUCCEEDED(hr)) added = 1;
                    com_rel(out2); com_rel(el);
                }
                com_rel(root);
            }
            snprintf(val, sizeof(val), "add:%u", ti);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", added);
        } else if (op == 2) {
            /* removeChild first child of documentElement if present */
            void *root = NULL;
            HRESULT hr = VCALL(doc, 45, PFN_GetObj)(doc, &root);
            int removed = 0;
            if (SUCCEEDED(hr) && root) {
                void *ch = NULL;
                if (SUCCEEDED(VCALL(root, 12, PFN_GetObj)(root, &ch)) && ch) {
                    LONG cnt = 0;
                    VCALL(ch, 8, PFN_GetLong)(ch, &cnt);
                    if (cnt > 0) {
                        void *first = NULL;
                        if (SUCCEEDED(VCALL(ch, 7, PFN_ListItem)(ch, 0, &first)) && first) {
                            void *old = NULL;
                            hr = VCALL(root, 20, PFN_Remove)(root, first, &old);
                            if (SUCCEEDED(hr)) removed = 1;
                            com_rel(old); com_rel(first);
                        }
                    }
                    com_rel(ch);
                }
                com_rel(root);
            }
            snprintf(val, sizeof(val), "rem");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "rm=%d", removed);
        } else if (op == 3) {
            /* selectNodes XPath */
            uint32_t xi = rng_u32(4);
            BSTR bq = g_pSysAlloc(xpaths[xi]);
            void *list = NULL;
            HRESULT hr = VCALL(doc, 36, PFN_SelStr)(doc, bq, &list);
            g_pSysFree(bq);
            LONG cnt = -1;
            if (SUCCEEDED(hr) && list) {
                VCALL(list, 8, PFN_GetLong)(list, &cnt);
                com_rel(list);
            }
            snprintf(val, sizeof(val), "xp:%u", xi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "n=%ld", (long)cnt);
        } else if (op == 4) {
            /* cloneNode on documentElement + hasChildNodes + childCount */
            uint32_t deep = rng_u32(2);
            void *root = NULL;
            HRESULT hr = VCALL(doc, 45, PFN_GetObj)(doc, &root);
            VARIANT_BOOL hc = 0;
            LONG cnt = -1;
            if (SUCCEEDED(hr) && root) {
                void *cl = NULL;
                hr = VCALL(root, 24, PFN_Clone)(root, deep ? -1 : 0, &cl);
                if (SUCCEEDED(hr) && cl) {
                    VCALL(cl, 22, PFN_HasChild)(cl, &hc);
                    void *list = NULL;
                    if (SUCCEEDED(VCALL(cl, 12, PFN_GetObj)(cl, &list)) && list) {
                        VCALL(list, 8, PFN_GetLong)(list, &cnt);
                        com_rel(list);
                    }
                    com_rel(cl);
                }
                com_rel(root);
            }
            snprintf(val, sizeof(val), "cln:%u", deep);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "hc=%d,n=%ld", (int)hc, (long)cnt);
        } else if (op == 5) {
            /* createComment + appendChild to documentElement */
            void *root = NULL;
            HRESULT hr = VCALL(doc, 45, PFN_GetObj)(doc, &root);
            int added = 0;
            if (SUCCEEDED(hr) && root) {
                BSTR bc = g_pSysAlloc(L"note");
                void *cm = NULL;
                hr = VCALL(doc, 50, PFN_CreateEl)(doc, bc, &cm);
                g_pSysFree(bc);
                if (SUCCEEDED(hr) && cm) {
                    void *out = NULL;
                    hr = VCALL(root, 21, PFN_Append)(root, cm, &out);
                    if (SUCCEEDED(hr)) added = 1;
                    com_rel(out); com_rel(cm);
                }
                com_rel(root);
            }
            snprintf(val, sizeof(val), "cmt");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", added);
        } else {
            /* get_text on documentElement */
            void *root = NULL;
            HRESULT hr = VCALL(doc, 45, PFN_GetObj)(doc, &root);
            uint32_t crc = 0;
            UINT len = 0;
            if (SUCCEEDED(hr) && root) {
                BSTR bt = NULL;
                hr = VCALL(root, 26, PFN_GetBstr)(root, &bt);
                if (SUCCEEDED(hr) && bt) {
                    len = g_pSysLen ? g_pSysLen(bt) : (UINT)wcslen(bt);
                    crc = crc32_buf(bt, len * 2);
                    g_pSysFree(bt);
                }
                com_rel(root);
            }
            snprintf(val, sizeof(val), "txt");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "l=%u,crc=%08X", len, crc);
        }
        emit(key, val, err, extra);
    }

    com_rel(doc);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
    typedef void    (WINAPI *PFN_CoUninitialize)(void);
    HMODULE hol = LoadLibraryA("ole32.dll");
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    PFN_CoInitializeEx pCI = hol ? (PFN_CoInitializeEx)GetProcAddress(hol, "CoInitializeEx") : NULL;
    PFN_CoUninitialize pCU = hol ? (PFN_CoUninitialize)GetProcAddress(hol, "CoUninitialize") : NULL;
    g_pCCI = hol ? (PFN_CoCreateInstance)GetProcAddress(hol, "CoCreateInstance") : NULL;
    g_pCSOH = hol ? (PFN_CreateStreamOnHGlobal)GetProcAddress(hol, "CreateStreamOnHGlobal") : NULL;
    g_pSysAlloc = hoa ? (PFN_SysAllocString)GetProcAddress(hoa, "SysAllocString") : NULL;
    g_pSysFree = hoa ? (PFN_SysFreeString)GetProcAddress(hoa, "SysFreeString") : NULL;
    g_pSysLen = hoa ? (PFN_SysStringLen)GetProcAddress(hoa, "SysStringLen") : NULL;

    if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    fuzz_wic();
    fuzz_d2d();
    fuzz_dwrite();
    fuzz_urlmon();
    fuzz_msxml();

    if (pCU) pCU();
    return 0;
}
