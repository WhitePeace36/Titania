/*
 * Pass 1 Differential Fuzzer Suite 3 (p8s3) — 3-Stage Win11 26100 vs Titania
 * Differential Fuzzer for GDI/GDI+/WIC/DWrite/D2D1/DComp/DirectML/OpenGL/D3DKMT/XPS
 * (28 target src/ files across 3 pools: gdi_gp, wic_dwrite, d2d_dml).
 *
 *   Stage 1 (seed=0):    deterministic parameter & boundary sweeps
 *   Stage 2 (seeds/steps): stateful multi-step object lifecycles
 *   Stage 3A (seeds):    mutated structured binary blobs (sf_mutate_blob)
 *   Stage 3B (step=9999): bounded multi-threaded concurrency stress
 *
 * Compiles cleanly with 0 warnings under x86_64-w64-mingw32-gcc and
 * i686-w64-mingw32-gcc (-O2 -Wall -Wextra -Itests/seq_fuzz).
 */

#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef CINTERFACE
#define CINTERFACE
#endif
#ifndef INITGUID
#define INITGUID
#endif

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <objbase.h>
#include <ole2.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <math.h>
#include <limits.h>

#define SLOT(o, i) ((*(void ***)(o))[i])
#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define HR_NORM(hr) ((int64_t)(int32_t)(hr))

static int is_titania(void) {
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    return nt != NULL && GetProcAddress(nt, "wine_get_version") != NULL;
}

/* ---- Shared little/big-endian & memory-stream helpers ---- */

static void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void wr24_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)(v & 0xFFu);
}

static void wr32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t calc_crc32(const uint8_t *d, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}

static IStream *make_mem_stream(const void *data, size_t len) {
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1u);
    if (!hg) return NULL;
    if (len && data) {
        void *p = GlobalLock(hg);
        if (p) {
            memcpy(p, data, len);
            GlobalUnlock(hg);
        }
    }
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &s))) {
        GlobalFree(hg);
        return NULL;
    }
    if (!len) {
        ULARGE_INTEGER z;
        z.QuadPart = 0;
        IStream_SetSize(s, z);
    }
    return s;
}

static uint8_t *stream_to_bytes(IStream *s, size_t *out_len) {
    STATSTG st;
    memset(&st, 0, sizeof(st));
    *out_len = 0;
    if (FAILED(IStream_Stat(s, &st, STATFLAG_NONAME))) return NULL;
    if (st.cbSize.QuadPart > (ULONGLONG)(4u * 1024u * 1024u)) return NULL;
    size_t n = (size_t)st.cbSize.QuadPart;
    uint8_t *b = (uint8_t *)malloc(n ? n : 1u);
    if (!b) return NULL;
    LARGE_INTEGER z;
    z.QuadPart = 0;
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    ULONG got = 0;
    if (n) IStream_Read(s, b, (ULONG)n, &got);
    *out_len = (size_t)got;
    return b;
}

static ULONG build_min_emf(uint8_t *buf) {
    memset(buf, 0, 120);
    wr32_le(buf + 0, 1);        /* EMR_HEADER */
    wr32_le(buf + 4, 100);
    wr32_le(buf + 8, 0); wr32_le(buf + 12, 0); wr32_le(buf + 16, 80); wr32_le(buf + 20, 60);
    wr32_le(buf + 24, 0); wr32_le(buf + 28, 0); wr32_le(buf + 32, 2540); wr32_le(buf + 36, 1270);
    wr32_le(buf + 40, 0x464D4520u); /* " EMF" */
    wr32_le(buf + 44, 0x10000u);
    wr32_le(buf + 48, 120);
    wr32_le(buf + 52, 2);
    wr16_le(buf + 56, 1);       /* sHandles >= 1 required by Win11 GDI/GDI+ */
    wr32_le(buf + 72, 1920); wr32_le(buf + 76, 1080);
    wr32_le(buf + 80, 508);  wr32_le(buf + 84, 286);
    wr32_le(buf + 100, 14);     /* EMR_EOF */
    wr32_le(buf + 104, 20);
    wr32_le(buf + 112, 16);     /* offPalEntries = 16 for 20-byte EMR_EOF */
    wr32_le(buf + 116, 20);
    return 120;
}

static size_t build_rb_swap_icc(uint8_t *p, size_t cap) {
    if (cap < 368) return 0;
    memset(p, 0, 368);
    wr32_be(p + 0, 368);
    wr32_be(p + 8, 0x02100000u);
    memcpy(p + 12, "mntrRGB XYZ ", 12);
    memcpy(p + 36, "acsp", 4);
    wr32_be(p + 68, 0x0000F6D6u); wr32_be(p + 72, 0x00010000u); wr32_be(p + 76, 0x0000D32Du);
    wr32_be(p + 128, 7);
    static const struct { const char *t; uint32_t off, sz; } tags[7] = {
        { "wtpt", 216, 20 }, { "rXYZ", 236, 20 }, { "gXYZ", 256, 20 }, { "bXYZ", 276, 20 },
        { "rTRC", 296, 14 }, { "gTRC", 296, 14 }, { "bTRC", 296, 14 },
    };
    for (int i = 0; i < 7; i++) {
        uint8_t *e = p + 132 + i * 12;
        memcpy(e, tags[i].t, 4);
        wr32_be(e + 4, tags[i].off);
        wr32_be(e + 8, tags[i].sz);
    }
    memcpy(p + 216, "XYZ ", 4); wr32_be(p + 224, 0x0000F351u); wr32_be(p + 228, 0x00010000u); wr32_be(p + 232, 0x000116CCu);
    memcpy(p + 236, "XYZ ", 4); wr32_be(p + 244, 0x000024A0u); wr32_be(p + 248, 0x00000F84u); wr32_be(p + 252, 0x0000B6CFu);
    memcpy(p + 256, "XYZ ", 4); wr32_be(p + 264, 0x00006299u); wr32_be(p + 268, 0x0000B785u); wr32_be(p + 272, 0x000018DAu);
    memcpy(p + 276, "XYZ ", 4); wr32_be(p + 284, 0x00006FA2u); wr32_be(p + 288, 0x000038F5u); wr32_be(p + 292, 0x00000390u);
    memcpy(p + 296, "curv", 4); wr32_be(p + 304, 1); wr16_be(p + 308, 0x0233u);
    return 368;
}

static size_t build_clut_icc(uint8_t *p, size_t cap) {
    const size_t total = 128 + 4 + 12 + 48 + 256 * 3 + 2 * 2 * 2 * 3 + 256 * 3;
    if (cap < total) return 0;
    memset(p, 0, total);
    wr32_be(p + 0, (uint32_t)total);
    wr32_be(p + 8, 0x02100000u);
    memcpy(p + 12, "mntrRGB XYZ ", 12);
    memcpy(p + 36, "acsp", 4);
    wr32_be(p + 68, 0x0000F6D6u); wr32_be(p + 72, 0x00010000u); wr32_be(p + 76, 0x0000D32Du);
    wr32_be(p + 128, 1);
    memcpy(p + 132, "A2B0", 4);
    wr32_be(p + 136, 144);
    wr32_be(p + 140, (uint32_t)(total - 144));
    uint8_t *mft = p + 144;
    memcpy(mft, "mft1", 4);
    mft[8] = 3; mft[9] = 3; mft[10] = 2;
    wr32_be(mft + 12, 0x00010000u); wr32_be(mft + 28, 0x00010000u); wr32_be(mft + 44, 0x00010000u);
    for (int c = 0; c < 3; c++)
        for (int i = 0; i < 256; i++) mft[48 + c * 256 + i] = (uint8_t)i;
    uint8_t *grid = mft + 48 + 768;
    static const uint8_t corners[8][3] = {
        {0,0,0}, {18,8,91}, {49,92,12}, {67,100,103},
        {56,28,2}, {74,36,93}, {105,120,14}, {123,128,105}
    };
    for (int i = 0; i < 8; i++) {
        grid[i * 3 + 0] = corners[i][0];
        grid[i * 3 + 1] = corners[i][1];
        grid[i * 3 + 2] = corners[i][2];
    }
    for (int c = 0; c < 3; c++)
        for (int i = 0; i < 256; i++) mft[48 + 768 + 24 + c * 256 + i] = (uint8_t)i;
    return total;
}

/* ============================================================================
 * POOL 1: gdi_gp
 * Covers: gdi_blit.cpp, gdiplus_draw.cpp, gdiplus_image.cpp, gdiplus.cpp,
 *         gdiplus_metafile.cpp, gdi_ddi_local_ext.cpp, opengl.cpp, dwmapi_ext.cpp
 * ============================================================================ */

typedef int   GpStatus;
typedef float GpReal;
typedef DWORD GpARGB;
typedef void  GpGraphics, GpImage, GpBitmap, GpBrush, GpSolidFill, GpLineGradient, GpPen;
typedef void  GpFontFamily, GpFont, GpStringFormat, GpMatrix;
typedef struct { GpReal X, Y; } GpPointF;
typedef struct { GpReal X, Y, Width, Height; } GpRectF;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { UINT id; ULONG length; WORD type; void *value; } GpPropItem;
typedef struct { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GpEncParam;
typedef struct { UINT Count; GpEncParam Parameter[1]; } GpEncParams;

enum {
    GP_Ok = 0, GP_InvalidParam = 2, GP_OOM = 3, GP_NotImpl = 6,
    GP_UnitPixel = 2, GP_UnitPoint = 3, GP_UnitInch = 4, GP_UnitDocument = 5, GP_UnitMillimeter = 6,
    GP_Fmt32bppARGB = 0x26200A
};

typedef struct {
    HMODULE hgp;
    ULONG_PTR tok;
    GpStatus (WINAPI *Startup)(ULONG_PTR *, const GpStartupIn *, void *);
    void     (WINAPI *Shutdown)(ULONG_PTR);
    GpStatus (WINAPI *CreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, GpBitmap **);
    GpStatus (WINAPI *DisposeImage)(GpImage *);
    GpStatus (WINAPI *GetImageGraphicsContext)(GpImage *, GpGraphics **);
    GpStatus (WINAPI *DeleteGraphics)(GpGraphics *);
    GpStatus (WINAPI *GraphicsClear)(GpGraphics *, GpARGB);
    GpStatus (WINAPI *BitmapGetPixel)(GpBitmap *, INT, INT, GpARGB *);
    GpStatus (WINAPI *BitmapSetPixel)(GpBitmap *, INT, INT, GpARGB);
    GpStatus (WINAPI *BitmapSetResolution)(GpBitmap *, GpReal, GpReal);
    GpStatus (WINAPI *SetInterpolationMode)(GpGraphics *, INT);
    GpStatus (WINAPI *SetPixelOffsetMode)(GpGraphics *, INT);
    GpStatus (WINAPI *RotateWorldTransform)(GpGraphics *, GpReal, INT);
    GpStatus (WINAPI *TranslateWorldTransform)(GpGraphics *, GpReal, GpReal, INT);
    GpStatus (WINAPI *ResetWorldTransform)(GpGraphics *);
    GpStatus (WINAPI *SetClipRect)(GpGraphics *, GpReal, GpReal, GpReal, GpReal, INT);
    GpStatus (WINAPI *ResetClip)(GpGraphics *);
    GpStatus (WINAPI *CreateSolidFill)(GpARGB, GpSolidFill **);
    GpStatus (WINAPI *DeleteBrush)(GpBrush *);
    GpStatus (WINAPI *GetGenericFontFamilySansSerif)(GpFontFamily **);
    GpStatus (WINAPI *DeleteFontFamily)(GpFontFamily *);
    GpStatus (WINAPI *CreateFont)(const GpFontFamily *, GpReal, INT, INT, GpFont **);
    GpStatus (WINAPI *DeleteFont)(GpFont *);
    GpStatus (WINAPI *DrawString)(GpGraphics *, const WCHAR *, INT, const GpFont *, const GpRectF *, const GpStringFormat *, const GpBrush *);
    GpStatus (WINAPI *DrawDriverString)(GpGraphics *, const UINT16 *, INT, const GpFont *, const GpBrush *, const GpPointF *, INT, const GpMatrix *);
    GpStatus (WINAPI *CreateMatrix2)(GpReal, GpReal, GpReal, GpReal, GpReal, GpReal, GpMatrix **);
    GpStatus (WINAPI *DeleteMatrix)(GpMatrix *);
    GpStatus (WINAPI *DrawImageRectRect)(GpGraphics *, GpImage *, GpReal, GpReal, GpReal, GpReal, GpReal, GpReal, GpReal, GpReal, INT, const void *, void *, void *);
    GpStatus (WINAPI *DrawImagePointRect)(GpGraphics *, GpImage *, GpReal, GpReal, GpReal, GpReal, GpReal, GpReal, INT);
    GpStatus (WINAPI *DrawImagePointsRect)(GpGraphics *, GpImage *, const GpPointF *, INT, GpReal, GpReal, GpReal, GpReal, INT, const void *, void *, void *);
    GpStatus (WINAPI *CreatePen1)(GpARGB, GpReal, INT, GpPen **);
    GpStatus (WINAPI *DeletePen)(GpPen *);
    GpStatus (WINAPI *SetPenDashArray)(GpPen *, const GpReal *, INT);
    GpStatus (WINAPI *GetPenDashArray)(GpPen *, GpReal *, INT);
    GpStatus (WINAPI *SetPenCompoundArray)(GpPen *, const GpReal *, INT);
    GpStatus (WINAPI *GetPenCompoundArray)(GpPen *, GpReal *, INT);
    GpStatus (WINAPI *CreateLineBrush)(const GpPointF *, const GpPointF *, GpARGB, GpARGB, INT, GpLineGradient **);
    GpStatus (WINAPI *SetLineBlend)(GpLineGradient *, const GpReal *, const GpReal *, INT);
    GpStatus (WINAPI *GetLineBlend)(GpLineGradient *, GpReal *, GpReal *, INT);
    GpStatus (WINAPI *SetLinePresetBlend)(GpLineGradient *, const GpARGB *, const GpReal *, INT);
    GpStatus (WINAPI *GetLinePresetBlend)(GpLineGradient *, GpARGB *, GpReal *, INT);
    GpStatus (WINAPI *CreateStreamOnFile)(const WCHAR *, UINT, IStream **);
    GpStatus (WINAPI *SetPropertyItem)(GpImage *, const GpPropItem *);
    GpStatus (WINAPI *GetPropertyItemSize)(GpImage *, UINT, UINT *);
    GpStatus (WINAPI *GetEncoderParameterListSize)(GpImage *, const GUID *, UINT *);
    GpStatus (WINAPI *GetEncoderParameterList)(GpImage *, const GUID *, UINT, GpEncParams *);
    GpStatus (WINAPI *CreateMetafileFromStream)(IStream *, GpImage **);
    GpStatus (WINAPI *GetMetafileHeaderFromStream)(IStream *, void *);
    GpStatus (WINAPI *SetMetafileDownLevelRasterizationLimit)(GpImage *, UINT);
    GpStatus (WINAPI *GetMetafileDownLevelRasterizationLimit)(GpImage *, UINT *);
} GpApi;

static int gp_load(GpApi *a) {
    memset(a, 0, sizeof(*a));
    a->hgp = LoadLibraryA("gdiplus.dll");
    if (!a->hgp) return 0;
#define GSYM(f, name) a->f = (void *)GetProcAddress(a->hgp, name)
    GSYM(Startup, "GdiplusStartup");
    GSYM(Shutdown, "GdiplusShutdown");
    GSYM(CreateBitmapFromScan0, "GdipCreateBitmapFromScan0");
    GSYM(DisposeImage, "GdipDisposeImage");
    GSYM(GetImageGraphicsContext, "GdipGetImageGraphicsContext");
    GSYM(DeleteGraphics, "GdipDeleteGraphics");
    GSYM(GraphicsClear, "GdipGraphicsClear");
    GSYM(BitmapGetPixel, "GdipBitmapGetPixel");
    GSYM(BitmapSetPixel, "GdipBitmapSetPixel");
    GSYM(BitmapSetResolution, "GdipBitmapSetResolution");
    GSYM(SetInterpolationMode, "GdipSetInterpolationMode");
    GSYM(SetPixelOffsetMode, "GdipSetPixelOffsetMode");
    GSYM(RotateWorldTransform, "GdipRotateWorldTransform");
    GSYM(TranslateWorldTransform, "GdipTranslateWorldTransform");
    GSYM(ResetWorldTransform, "GdipResetWorldTransform");
    GSYM(SetClipRect, "GdipSetClipRect");
    GSYM(ResetClip, "GdipResetClip");
    GSYM(CreateSolidFill, "GdipCreateSolidFill");
    GSYM(DeleteBrush, "GdipDeleteBrush");
    GSYM(GetGenericFontFamilySansSerif, "GdipGetGenericFontFamilySansSerif");
    GSYM(DeleteFontFamily, "GdipDeleteFontFamily");
    GSYM(CreateFont, "GdipCreateFont");
    GSYM(DeleteFont, "GdipDeleteFont");
    GSYM(DrawString, "GdipDrawString");
    GSYM(DrawDriverString, "GdipDrawDriverString");
    GSYM(CreateMatrix2, "GdipCreateMatrix2");
    GSYM(DeleteMatrix, "GdipDeleteMatrix");
    GSYM(DrawImageRectRect, "GdipDrawImageRectRect");
    GSYM(DrawImagePointRect, "GdipDrawImagePointRect");
    GSYM(DrawImagePointsRect, "GdipDrawImagePointsRect");
    GSYM(CreatePen1, "GdipCreatePen1");
    GSYM(DeletePen, "GdipDeletePen");
    GSYM(SetPenDashArray, "GdipSetPenDashArray");
    GSYM(GetPenDashArray, "GdipGetPenDashArray");
    GSYM(SetPenCompoundArray, "GdipSetPenCompoundArray");
    GSYM(GetPenCompoundArray, "GdipGetPenCompoundArray");
    GSYM(CreateLineBrush, "GdipCreateLineBrush");
    GSYM(SetLineBlend, "GdipSetLineBlend");
    GSYM(GetLineBlend, "GdipGetLineBlend");
    GSYM(SetLinePresetBlend, "GdipSetLinePresetBlend");
    GSYM(GetLinePresetBlend, "GdipGetLinePresetBlend");
    GSYM(CreateStreamOnFile, "GdipCreateStreamOnFile");
    GSYM(SetPropertyItem, "GdipSetPropertyItem");
    GSYM(GetPropertyItemSize, "GdipGetPropertyItemSize");
    GSYM(GetEncoderParameterListSize, "GdipGetEncoderParameterListSize");
    GSYM(GetEncoderParameterList, "GdipGetEncoderParameterList");
    GSYM(CreateMetafileFromStream, "GdipCreateMetafileFromStream");
    GSYM(GetMetafileHeaderFromStream, "GdipGetMetafileHeaderFromStream");
    GSYM(SetMetafileDownLevelRasterizationLimit, "GdipSetMetafileDownLevelRasterizationLimit");
    GSYM(GetMetafileDownLevelRasterizationLimit, "GdipGetMetafileDownLevelRasterizationLimit");
#undef GSYM
    if (!a->Startup || !a->Shutdown || !a->CreateBitmapFromScan0) return 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    return a->Startup(&a->tok, &in, NULL) == GP_Ok;
}

static void gp_unload(GpApi *a) {
    if (a->Shutdown && a->tok) a->Shutdown(a->tok);
    a->tok = 0;
    if (a->hgp) FreeLibrary(a->hgp);
    a->hgp = NULL;
}

typedef struct {
    void *dhsurf; HANDLE hsurf; void *dhpdev; void *hdev;
    LONG cx, cy; ULONG cjBits; void *pvBits; void *pvScan0;
    LONG lDelta; ULONG iUniq; ULONG iBitmapFormat; USHORT iType; USHORT fjBitmap;
} SURFOBJ_L;

typedef struct {
    ULONG iUniq; RECT rclBounds; BYTE iDComplexity, iFComplexity, iMode, fjOptions;
} CLIPOBJ_L;

typedef struct { ULONG iSolidColor; void *pvRbrush; ULONG flColorType; } BRUSHOBJ_L;

typedef struct {
    HANDLE (WINAPI *CreateBitmap)(SIZE, LONG, ULONG, DWORD, void *);
    void * (WINAPI *LockSurface)(HANDLE);
    void   (WINAPI *UnlockSurface)(void *);
    BOOL   (WINAPI *DeleteSurface)(HANDLE);
    BOOL   (WINAPI *CopyBits)(void *, void *, void *, void *, const RECT *, const POINT *);
    BOOL   (WINAPI *BitBlt)(void *, void *, void *, void *, void *, const RECT *, const POINT *, const POINT *, void *, const POINT *, DWORD);
    BOOL   (WINAPI *StretchBlt)(void *, void *, void *, void *, void *, void *, const POINT *, const RECT *, const RECT *, const POINT *, ULONG);
    BOOL   (WINAPI *AlphaBlend)(void *, void *, void *, void *, const RECT *, const RECT *, void *);
    BOOL   (WINAPI *TransparentBlt)(void *, void *, void *, void *, const RECT *, const RECT *, ULONG, ULONG);
    BOOL   (WINAPI *GradientFill)(void *, void *, void *, void *, ULONG, void *, ULONG, const RECT *, const POINT *, ULONG);
    BOOL   (WINAPI *LineTo)(void *, void *, void *, LONG, LONG, LONG, LONG, const RECT *, DWORD);
} EngDdiApi;

static void eng_load(EngDdiApi *e) {
    memset(e, 0, sizeof(*e));
    HMODULE g = GetModuleHandleA("gdi32.dll");
    if (!g) return;
    e->CreateBitmap   = (HANDLE (WINAPI *)(SIZE, LONG, ULONG, DWORD, void *))(void *)GetProcAddress(g, "EngCreateBitmap");
    e->LockSurface    = (void * (WINAPI *)(HANDLE))(void *)GetProcAddress(g, "EngLockSurface");
    e->UnlockSurface  = (void   (WINAPI *)(void *))(void *)GetProcAddress(g, "EngUnlockSurface");
    e->DeleteSurface  = (BOOL   (WINAPI *)(HANDLE))(void *)GetProcAddress(g, "EngDeleteSurface");
    e->CopyBits       = (BOOL   (WINAPI *)(void *, void *, void *, void *, const RECT *, const POINT *))(void *)GetProcAddress(g, "EngCopyBits");
    e->BitBlt         = (BOOL   (WINAPI *)(void *, void *, void *, void *, void *, const RECT *, const POINT *, const POINT *, void *, const POINT *, DWORD))(void *)GetProcAddress(g, "EngBitBlt");
    e->StretchBlt     = (BOOL   (WINAPI *)(void *, void *, void *, void *, void *, void *, const POINT *, const RECT *, const RECT *, const POINT *, ULONG))(void *)GetProcAddress(g, "EngStretchBlt");
    e->AlphaBlend     = (BOOL   (WINAPI *)(void *, void *, void *, void *, const RECT *, const RECT *, void *))(void *)GetProcAddress(g, "EngAlphaBlend");
    e->TransparentBlt = (BOOL   (WINAPI *)(void *, void *, void *, void *, const RECT *, const RECT *, ULONG, ULONG))(void *)GetProcAddress(g, "EngTransparentBlt");
    e->GradientFill   = (BOOL   (WINAPI *)(void *, void *, void *, void *, ULONG, void *, ULONG, const RECT *, const POINT *, ULONG))(void *)GetProcAddress(g, "EngGradientFill");
    e->LineTo         = (BOOL   (WINAPI *)(void *, void *, void *, LONG, LONG, LONG, LONG, const RECT *, DWORD))(void *)GetProcAddress(g, "EngLineTo");
}

static HBITMAP make_dib32(int w, int h, uint32_t **out_px) {
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_px) *out_px = (uint32_t *)bits;
    return bm;
}

static int gp_count_lit(const GpApi *gp, GpBitmap *bmp, int x0, int x1, int y0, int y1) {
    int cnt = 0;
    for (int y = y0; y < y1; y++) {
        for (int x = x0; x < x1; x++) {
            GpARGB c = 0;
            if (gp->BitmapGetPixel(bmp, x, y, &c) == GP_Ok && (c & 0x00FFFFFFu) != 0)
                cnt++;
        }
    }
    return cnt;
}

typedef struct { float x, y; } PF_L;
typedef struct { float bbx, bby; PF_L org; float incx, incy; } GMF_L;

static void gdi_gp_stage1(sf_config_t *cfg, const GpApi *gp, const EngDdiApi *eng) {
    const char *pool = "gdi_gp";
    uint32_t step = 0;

    /* 1. PlgBlt sweeps */
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    uint32_t *spx = NULL, *dpx = NULL;
    HBITMAP sbm = make_dib32(16, 16, &spx);
    HBITMAP dbm = make_dib32(48, 48, &dpx);
    if (sdc && ddc && sbm && dbm && spx && dpx) {
        HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);
        for (int y = 0; y < 16; y++)
            for (int x = 0; x < 16; x++)
                spx[y * 16 + x] = (y < 8) ? (x < 8 ? 0x00FF0000u : 0x0000FF00u)
                                          : (x < 8 ? 0x000000FFu : 0x00FFFF00u);
        BYTE mbits[32];
        for (int y = 0; y < 16; y++) { mbits[y * 2] = 0xFF; mbits[y * 2 + 1] = 0x00; }
        HBITMAP mask = CreateBitmap(16, 16, 1, 1, mbits);

        POINT rot90[3] = { { 32, 8 }, { 32, 24 }, { 16, 8 } };
        for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
        sf_gle_arm();
        BOOL ok = PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, NULL, 0, 0);
        DWORD gle = sf_gle_read();
        uint32_t samp[5] = {
            dpx[12 * 48 + 28] & 0xFFFFFFu, dpx[20 * 48 + 28] & 0xFFFFFFu,
            dpx[12 * 48 + 20] & 0xFFFFFFu, dpx[20 * 48 + 20] & 0xFFFFFFu,
            dpx[2 * 48 + 2] & 0xFFFFFFu
        };
        sf_log_step(cfg, pool, 0, ++step, "plgblt_rot90", ok, gle, "h=%016llx",
                    (unsigned long long)sf_hash_bytes(samp, sizeof(samp)));

        POINT rot45[3] = { { 24, 4 }, { 36, 16 }, { 12, 16 } };
        for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
        sf_gle_arm();
        ok = PlgBlt(ddc, rot45, sdc, 0, 0, 16, 16, NULL, 0, 0);
        gle = sf_gle_read();
        int c_hit = ((dpx[16 * 48 + 24] & 0xFFFFFFu) != 0x112233u);
        int bg_ok = ((dpx[1 * 48 + 1] & 0xFFFFFFu) == 0x112233u);
        sf_log_step(cfg, pool, 0, ++step, "plgblt_rot45", ok, gle, "hit=%d,bg=%d", c_hit, bg_ok);

        if (mask) {
            for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00445566u;
            sf_gle_arm();
            ok = PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, mask, 0, 0);
            gle = sf_gle_read();
            uint32_t ms[4] = {
                dpx[12 * 48 + 28] & 0xFFFFFFu, dpx[20 * 48 + 28] & 0xFFFFFFu,
                dpx[12 * 48 + 20] & 0xFFFFFFu, dpx[20 * 48 + 20] & 0xFFFFFFu
            };
            sf_log_step(cfg, pool, 0, ++step, "plgblt_rot90_mask", ok, gle, "h=%016llx",
                        (unsigned long long)sf_hash_bytes(ms, sizeof(ms)));
            DeleteObject(mask);
        }

        sf_gle_arm();
        ok = PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, sbm, 0, 0);
        sf_log_step(cfg, pool, 0, ++step, "plgblt_badmask", ok, sf_gle_read(), "");

        POINT degen[3] = { { 10, 10 }, { 20, 10 }, { 30, 10 } };
        for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00778899u;
        sf_gle_arm();
        ok = PlgBlt(ddc, degen, sdc, 0, 0, 16, 16, NULL, 0, 0);
        sf_log_step(cfg, pool, 0, ++step, "plgblt_degen", ok, sf_gle_read(), "unt=%d",
                    (dpx[10 * 48 + 15] & 0xFFFFFFu) == 0x778899u);

        for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
        sf_gle_arm();
        ok = PlgBlt(ddc, rot90, sdc, 16, 0, -16, 16, NULL, 0, 0);
        sf_log_step(cfg, pool, 0, ++step, "plgblt_negw", ok, sf_gle_read(), "tl=%06x,tr=%06x",
                    (unsigned)(dpx[12 * 48 + 28] & 0xFFFFFFu), (unsigned)(dpx[20 * 48 + 28] & 0xFFFFFFu));

        POINT self90[3] = { { 16, 0 }, { 16, 16 }, { 0, 0 } };
        sf_gle_arm();
        ok = PlgBlt(sdc, self90, sdc, 0, 0, 16, 16, NULL, 0, 0);
        gle = sf_gle_read();
        uint32_t ss[4] = {
            spx[4 * 16 + 12] & 0xFFFFFFu, spx[12 * 16 + 12] & 0xFFFFFFu,
            spx[4 * 16 + 4] & 0xFFFFFFu,  spx[12 * 16 + 4] & 0xFFFFFFu
        };
        sf_log_step(cfg, pool, 0, ++step, "plgblt_self", ok, gle, "h=%016llx",
                    (unsigned long long)sf_hash_bytes(ss, sizeof(ss)));

        SelectObject(sdc, os);
        SelectObject(ddc, od);
    }
    if (sbm) DeleteObject(sbm);
    if (dbm) DeleteObject(dbm);
    if (sdc) DeleteDC(sdc);
    if (ddc) DeleteDC(ddc);

    /* 2. GDI+ DrawString/DriverString rotated, non-pixel srcUnit, CreateStreamOnFile, EncoderParams, Metafile */
    if (gp->tok) {
        GpBitmap *bmp = NULL, *src = NULL;
        GpGraphics *g = NULL;
        GpSolidFill *white = NULL;
        GpFontFamily *fam = NULL;
        GpFont *font = NULL;
        if (gp->CreateBitmapFromScan0(64, 64, 0, GP_Fmt32bppARGB, NULL, &bmp) == GP_Ok &&
            gp->GetImageGraphicsContext(bmp, &g) == GP_Ok &&
            gp->CreateSolidFill(0xFFFFFFFFu, &white) == GP_Ok &&
            gp->GetGenericFontFamilySansSerif(&fam) == GP_Ok &&
            gp->CreateFont(fam, 24.0f, 0, GP_UnitPixel, &font) == GP_Ok) {

            gp->GraphicsClear(g, 0xFF000000u);
            gp->RotateWorldTransform(g, 90.0f, 0);
            gp->TranslateWorldTransform(g, 48.0f, 8.0f, 1);
            GpRectF lay = { 0.0f, 0.0f, 48.0f, 48.0f };
            GpStatus st = gp->DrawString(g, L"H", 1, font, &lay, NULL, white);
            int lit = gp_count_lit(gp, bmp, 0, 64, 0, 64);
            sf_log_step(cfg, pool, 0, ++step, "gp_drawstr_rot90", st, 0, "lit=%d", lit > 5);

            gp->ResetWorldTransform(g);
            gp->GraphicsClear(g, 0xFF000000u);
            gp->SetClipRect(g, 0.0f, 0.0f, 16.0f, 64.0f, 0);
            gp->RotateWorldTransform(g, 90.0f, 0);
            gp->TranslateWorldTransform(g, 48.0f, 8.0f, 1);
            st = gp->DrawString(g, L"HHHH", 4, font, &lay, NULL, white);
            int out_clip = gp_count_lit(gp, bmp, 20, 64, 0, 64);
            gp->ResetClip(g);
            sf_log_step(cfg, pool, 0, ++step, "gp_drawstr_clip", st, 0, "out0=%d", out_clip == 0);

            gp->ResetWorldTransform(g);
            gp->GraphicsClear(g, 0xFF000000u);
            GpMatrix *rotm = NULL;
            if (gp->CreateMatrix2(0.0f, 1.0f, -1.0f, 0.0f, 48.0f, 12.0f, &rotm) == GP_Ok && rotm) {
                GpPointF dpos[2] = { { 0.0f, 0.0f }, { 16.0f, 0.0f } };
                UINT16 dtxt[2] = { 'H', 'I' };
                st = gp->DrawDriverString(g, dtxt, 2, font, white, dpos, 5, rotm);
                lit = gp_count_lit(gp, bmp, 0, 64, 0, 64);
                gp->DeleteMatrix(rotm);
                sf_log_step(cfg, pool, 0, ++step, "gp_driverstr_rot", st, 0, "lit=%d", lit > 5);
            }

            if (gp->CreateBitmapFromScan0(96, 96, 0, GP_Fmt32bppARGB, NULL, &src) == GP_Ok && src) {
                gp->BitmapSetResolution(src, 96.0f, 96.0f);
                for (int y = 0; y < 96; y++)
                    for (int x = 0; x < 96; x++)
                        gp->BitmapSetPixel(src, x, y, x < 48 ? 0xFFFF0000u : 0xFF00FF00u);
                gp->SetInterpolationMode(g, 5);
                gp->SetPixelOffsetMode(g, 4);

                gp->GraphicsClear(g, 0xFF000000u);
                st = gp->DrawImageRectRect(g, src, 0, 0, 16, 16, 0.5f, 0.0f, 0.5f, 1.0f, GP_UnitInch, NULL, NULL, NULL);
                GpARGB px = 0;
                gp->BitmapGetPixel(bmp, 8, 8, &px);
                sf_log_step(cfg, pool, 0, ++step, "gp_img_inch", st, 0, "rgb=%06x", (unsigned)(px & 0xFFFFFFu));

                gp->GraphicsClear(g, 0xFF000000u);
                st = gp->DrawImagePointRect(g, src, 0, 0, 12.7f, 0.0f, 12.7f, 12.7f, GP_UnitMillimeter);
                px = 0; gp->BitmapGetPixel(bmp, 8, 8, &px);
                sf_log_step(cfg, pool, 0, ++step, "gp_ptrect_mm", st, 0, "rgb=%06x", (unsigned)(px & 0xFFFFFFu));

                gp->GraphicsClear(g, 0xFF000000u);
                GpPointF pts3[3] = { { 0.0f, 0.0f }, { 16.0f, 0.0f }, { 0.0f, 16.0f } };
                st = gp->DrawImagePointsRect(g, src, pts3, 3, 36.0f, 0.0f, 36.0f, 72.0f, GP_UnitPoint, NULL, NULL, NULL);
                px = 0; gp->BitmapGetPixel(bmp, 8, 8, &px);
                sf_log_step(cfg, pool, 0, ++step, "gp_ptsrect_pt", st, 0, "rgb=%06x", (unsigned)(px & 0xFFFFFFu));

                st = gp->DrawImageRectRect(g, src, 0, 0, 8, 8, 0, 0, 8, 8, 99, NULL, NULL, NULL);
                sf_log_step(cfg, pool, 0, ++step, "gp_img_badunit", st, 0, "");
                gp->DisposeImage(src);
            }

            if (gp->CreateStreamOnFile) {
                IStream *rs = NULL;
                st = gp->CreateStreamOnFile(NULL, 0, NULL);
                sf_log_step(cfg, pool, 0, ++step, "gp_strm_null", st, 0, "");
                st = gp->CreateStreamOnFile(L"C:\\nonexistent_p8s3.tmp", GENERIC_READ, &rs);
                sf_log_step(cfg, pool, 0, ++step, "gp_strm_path", st, 0, "null=%d", rs == NULL);
                REL(rs);
            }

            if (gp->GetEncoderParameterListSize && gp->GetEncoderParameterList) {
                static const GUID kEncs[5] = {
                    { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }, /* TIFF */
                    { 0x557cf402, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }, /* GIF */
                    { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }, /* JPEG */
                    { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }, /* PNG */
                    { 0x557cf400, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }, /* BMP */
                };
                static const char *kNames[5] = { "gp_encp_tiff", "gp_encp_gif", "gp_encp_jpeg", "gp_encp_png", "gp_encp_bmp" };
                for (int i = 0; i < 5; i++) {
                    UINT sz = 57005u;
                    GpStatus st1 = gp->GetEncoderParameterListSize(bmp, &kEncs[i], &sz);
                    UINT cnt = 0;
                    GpStatus st2 = -1, st_short = -1;
                    if (st1 == GP_Ok && sz > 0 && sz <= 4096) {
                        GpEncParams *ep = (GpEncParams *)calloc(1, sz);
                        if (ep) {
                            st_short = gp->GetEncoderParameterList(bmp, &kEncs[i], sz - 1, ep);
                            st2 = gp->GetEncoderParameterList(bmp, &kEncs[i], sz, ep);
                            if (st2 == GP_Ok) cnt = ep->Count;
                            free(ep);
                        }
                    }
                    sf_log_step(cfg, pool, 0, ++step, kNames[i], st1, 0, "sz=%u,st2=%d,sh=%d,cnt=%u",
                                sz, st2, st_short, cnt);
                }
            }

            if (gp->CreateMetafileFromStream && gp->GetMetafileHeaderFromStream) {
                uint8_t emf[120];
                build_min_emf(emf);
                IStream *es = make_mem_stream(emf, sizeof(emf));
                if (es) {
                    GpImage *mf = NULL;
                    GpStatus st1 = gp->CreateMetafileFromStream(es, &mf);
                    UINT lim = 0;
                    GpStatus st_lim = -1;
                    if (st1 == GP_Ok && mf && gp->SetMetafileDownLevelRasterizationLimit && gp->GetMetafileDownLevelRasterizationLimit) {
                        gp->SetMetafileDownLevelRasterizationLimit(mf, 144);
                        st_lim = gp->GetMetafileDownLevelRasterizationLimit(mf, &lim);
                    }
                    if (mf) gp->DisposeImage(mf);
                    IStream_Release(es);
                    sf_log_step(cfg, pool, 0, ++step, "gp_metafile_emf", st1, 0, "limst=%d,lim=%u", st_lim, lim);
                }
            }
        }
        if (font) gp->DeleteFont(font);
        if (fam) gp->DeleteFontFamily(fam);
        if (white) gp->DeleteBrush(white);
        if (g) gp->DeleteGraphics(g);
        if (bmp) gp->DisposeImage(bmp);
    }

    /* 3. gdi_ddi_local_ext: EngCopyBits / EngBitBlt / EngStretchBlt / EngAlphaBlend / EngTransparentBlt / EngGradientFill / EngLineTo */
    {
        uint64_t h_copy = 0;
        int ok_copy = 0, ok_blt = 0, ok_bad = 0, ok_null = 0;
        int ok_st = 0, ok_ab = 0, ab_mid = 0, ok_tb = 0, ok_ln = 0;
        DWORD p0_blt = 0, p0_st = 0, p3_st = 0, p0_tb = 0, p1_tb = 0, ln_l = 0, ln_r = 0;
        int active = 0;
        if (eng->CreateBitmap && eng->LockSurface && eng->CopyBits && eng->BitBlt) {
            SIZE sz = { 16, 16 };
            HANDLE hs = eng->CreateBitmap(sz, 0, 6 /* BMF_32BPP */, 1 /* BMF_TOPDOWN */, NULL);
            HANDLE hd = eng->CreateBitmap(sz, 0, 6, 1, NULL);
            SURFOBJ_L *ss = hs ? (SURFOBJ_L *)eng->LockSurface(hs) : NULL;
            SURFOBJ_L *sd = hd ? (SURFOBJ_L *)eng->LockSurface(hd) : NULL;
            if (ss && sd && ss->pvScan0 && sd->pvScan0) {
                active = 1;
                DWORD *spx2 = (DWORD *)ss->pvScan0;
                DWORD *dpx2 = (DWORD *)sd->pvScan0;
                for (int i = 0; i < 256; i++) spx2[i] = 0x11223344u;
                memset(dpx2, 0, 1024);
                RECT rd = { 2, 2, 10, 10 };
                POINT ps = { 0, 0 };
                CLIPOBJ_L clip = { 1, { 4, 4, 8, 8 }, 1, 0, 0, 0 };
                ok_copy = eng->CopyBits(sd, ss, &clip, NULL, &rd, &ps) != FALSE;
                h_copy = sf_hash_bytes(dpx2, 1024);

                BRUSHOBJ_L bo = { 0x00FF8040u, NULL, 0 };
                RECT rfull = { 0, 0, 16, 16 };
                BOOL ok1 = eng->BitBlt(sd, NULL, NULL, NULL, NULL, &rfull, NULL, NULL, &bo, NULL, 0xF0F0u);
                BOOL ok2 = eng->BitBlt(sd, ss, NULL, NULL, NULL, &rfull, &ps, NULL, NULL, NULL, 0x6666u);
                ok_blt = (ok1 && ok2);
                p0_blt = dpx2[0];
                SURFOBJ_L bad_src;
                memset(&bad_src, 0, sizeof(bad_src));
                ok_bad = eng->BitBlt(sd, &bad_src, NULL, NULL, NULL, &rfull, &ps, NULL, NULL, NULL, 0xCCCCu) != FALSE;
                ok_null = eng->CopyBits(NULL, ss, NULL, NULL, &rd, &ps) != FALSE;

                if (eng->StretchBlt && eng->AlphaBlend && eng->TransparentBlt && eng->GradientFill && eng->LineTo) {
                    spx2[0] = 0x00FF0000u; spx2[1] = 0x0000FF00u;
                    spx2[16] = 0x000000FFu; spx2[17] = 0x00FFFFFFu;
                    memset(dpx2, 0, 1024);
                    RECT rsrc2 = { 0, 0, 2, 2 }, rflip = { 4, 4, 0, 0 };
                    ok_st = eng->StretchBlt(sd, ss, NULL, NULL, NULL, NULL, NULL, &rflip, &rsrc2, NULL, 3) != FALSE;
                    p0_st = dpx2[0]; p3_st = dpx2[3 * 16 + 3];

                    for (int i = 0; i < 256; i++) { spx2[i] = 0x00FF0000u; dpx2[i] = 0x000000FFu; }
                    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
                    ok_ab = eng->AlphaBlend(sd, ss, NULL, NULL, &rsrc2, &rsrc2, &bf) != FALSE;
                    int r_mid = (int)((dpx2[0] >> 16) & 0xFFu);
                    ab_mid = (r_mid >= 120 && r_mid <= 136);

                    spx2[0] = 0x00FF00FFu; spx2[1] = 0x0000AA00u;
                    dpx2[0] = 0x00123456u; dpx2[1] = 0x00123456u;
                    RECT r2x1 = { 0, 0, 2, 1 };
                    ok_tb = eng->TransparentBlt(sd, ss, NULL, NULL, &r2x1, &r2x1, 0x00FF00FFu, 0) != FALSE;
                    p0_tb = dpx2[0] & 0xFFFFFFu; p1_tb = dpx2[1] & 0xFFFFFFu;

                    memset(dpx2, 0, 1024);
                    bo.iSolidColor = 0x0055AAFFu;
                    ok_ln = eng->LineTo(sd, NULL, &bo, INT_MIN, 2, INT_MAX, 2, &rfull, 0x0D0Du) != FALSE;
                    ln_l = dpx2[2 * 16] & 0xFFFFFFu; ln_r = dpx2[2 * 16 + 15] & 0xFFFFFFu;
                }
            }
            if (ss && eng->UnlockSurface) eng->UnlockSurface(ss);
            if (sd && eng->UnlockSurface) eng->UnlockSurface(sd);
            if (hs && eng->DeleteSurface) eng->DeleteSurface(hs);
            if (hd && eng->DeleteSurface) eng->DeleteSurface(hd);
        }
        /* Fixed 2 records regardless of UMPD availability so diff_run.py trace alignment stays invariant */
        sf_log_step(cfg, pool, 0, ++step, "eng_ddi_blt", active ? (ok_copy && ok_blt) : 0, 0,
                    "act=%d,h=%016llx,bad=%d,nul=%d,p0=%08lx",
                    active, (unsigned long long)h_copy, ok_bad, ok_null, (unsigned long)p0_blt);
        sf_log_step(cfg, pool, 0, ++step, "eng_ddi_ext", active ? (ok_st && ok_ab && ok_tb && ok_ln) : 0, 0,
                    "st=%06lx/%06lx,ab=%d,tb=%06lx/%06lx,ln=%06lx/%06lx",
                    (unsigned long)(p0_st & 0xFFFFFFu), (unsigned long)(p3_st & 0xFFFFFFu), ab_mid,
                    (unsigned long)p0_tb, (unsigned long)p1_tb, (unsigned long)ln_l, (unsigned long)ln_r);
    }

    /* 4. dwmapi_ext: DwmpDxGetWindowSharedSurface / DwmpDxUpdateWindowRedirectionBltSurface */
    {
        HMODULE dwm = LoadLibraryA("dwmapi.dll");
        typedef LONG (WINAPI *pGetSh_t)(HWND, LUID, HANDLE, DWORD, DWORD *, HANDLE *, ULONGLONG *);
        typedef LONG (WINAPI *pUpdR_t)(HWND, void *, void *, void *, void *, void *, void *, void *, void *);
        pGetSh_t pGetSh = dwm ? (pGetSh_t)(void *)GetProcAddress(dwm, "DwmpDxGetWindowSharedSurface") : NULL;
        pUpdR_t  pUpdR  = dwm ? (pUpdR_t)(void *)GetProcAddress(dwm, "DwmpDxUpdateWindowRedirectionBltSurface") : NULL;
        if (pGetSh && pUpdR) {
            LUID luid = { 0, 0 };
            DWORD fmt = 0;
            HANDLE hsurf = NULL;
            ULONGLONG u1 = 0, u2 = 0;
            LONG hr_nul = pGetSh(NULL, luid, NULL, 0, &fmt, &hsurf, &u1);
            LONG hr_upd_nul = pUpdR(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
            HWND hw = CreateWindowExA(0, "STATIC", "p8s3_dwm", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
            LONG hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
            int is_bmp = 0, bumped = 0;
            if (hw) {
                hr1 = pGetSh(hw, luid, NULL, 0, &fmt, &hsurf, &u1);
                is_bmp = (hsurf != NULL && GetObjectType(hsurf) == OBJ_BITMAP);
                hr2 = pUpdR(hw, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
                HANDLE hsurf2 = NULL;
                hr3 = pGetSh(hw, luid, NULL, 0, &fmt, &hsurf2, &u2);
                bumped = (u2 > u1);
                DestroyWindow(hw);
            }
            sf_log_step(cfg, pool, 0, ++step, "dwm_shared_surf", HR_NORM(hr1), 0,
                        "nul=%lx,un=%lx,u=%lx,r2=%lx,fmt=%lu,bmp=%d,inc=%d",
                        (unsigned long)hr_nul, (unsigned long)hr_upd_nul, (unsigned long)hr2,
                        (unsigned long)hr3, (unsigned long)fmt, is_bmp, bumped);
        } else {
            sf_log_step(cfg, pool, 0, ++step, "dwm_shared_surf", 0, 0, "present=0");
        }
        if (dwm) FreeLibrary(dwm);
    }

    /* 5. opengl: wglUseFontOutlinesW/A boundary & valid check */
    {
        HMODULE hgl = LoadLibraryA("opengl32.dll");
        typedef HGLRC (WINAPI *pCC_t)(HDC);
        typedef BOOL  (WINAPI *pDC_t)(HGLRC);
        typedef BOOL  (WINAPI *pMC_t)(HDC, HGLRC);
        typedef BOOL  (WINAPI *pOutW_t)(HDC, DWORD, DWORD, DWORD, float, float, int, GMF_L *);
        typedef BOOL  (WINAPI *pOutA_t)(HDC, DWORD, DWORD, DWORD, float, float, int, GMF_L *);
        typedef UINT  (WINAPI *pGL_t)(int);
        typedef void  (WINAPI *pDL_t)(UINT, int);
        typedef BYTE  (WINAPI *pIL_t)(UINT);
        typedef void  (WINAPI *pCL_t)(UINT);
        typedef UINT  (WINAPI *pGE_t)(void);
        pCC_t   pCC   = hgl ? (pCC_t)(void *)GetProcAddress(hgl, "wglCreateContext") : NULL;
        pDC_t   pDC   = hgl ? (pDC_t)(void *)GetProcAddress(hgl, "wglDeleteContext") : NULL;
        pMC_t   pMC   = hgl ? (pMC_t)(void *)GetProcAddress(hgl, "wglMakeCurrent") : NULL;
        pOutW_t pOutW = hgl ? (pOutW_t)(void *)GetProcAddress(hgl, "wglUseFontOutlinesW") : NULL;
        pOutA_t pOutA = hgl ? (pOutA_t)(void *)GetProcAddress(hgl, "wglUseFontOutlinesA") : NULL;
        pGL_t   pGL   = hgl ? (pGL_t)(void *)GetProcAddress(hgl, "glGenLists") : NULL;
        pDL_t   pDL   = hgl ? (pDL_t)(void *)GetProcAddress(hgl, "glDeleteLists") : NULL;
        pIL_t   pIL   = hgl ? (pIL_t)(void *)GetProcAddress(hgl, "glIsList") : NULL;
        pCL_t   pCL   = hgl ? (pCL_t)(void *)GetProcAddress(hgl, "glCallList") : NULL;
        pGE_t   pGE   = hgl ? (pGE_t)(void *)GetProcAddress(hgl, "glGetError") : NULL;
        if (pCC && pDC && pMC && pOutW && pOutA && pGL && pDL && pIL && pCL && pGE) {
            HWND hw = CreateWindowExA(0, "STATIC", "p8s3_gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
            HDC hdc = hw ? GetDC(hw) : NULL;
            PIXELFORMATDESCRIPTOR pfd;
            memset(&pfd, 0, sizeof(pfd));
            pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
            pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
            pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32; pfd.cDepthBits = 24;
            int pf = hdc ? ChoosePixelFormat(hdc, &pfd) : 0;
            HGLRC rc = (pf > 0 && SetPixelFormat(hdc, pf, &pfd)) ? pCC(hdc) : NULL;
            if (rc && pMC(hdc, rc)) {
                LOGFONTW lf;
                memset(&lf, 0, sizeof(lf));
                lf.lfHeight = -32;
                lf.lfWeight = FW_NORMAL;
                lf.lfCharSet = DEFAULT_CHARSET;
                wcscpy(lf.lfFaceName, L"Arial");
                HFONT hf = CreateFontIndirectW(&lf);
                HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;
                UINT base = pGL(8);
                GMF_L gmf[2];
                memset(gmf, 0, sizeof(gmf));
                sf_gle_arm();
                BOOL b_nul = pOutW(NULL, 'A', 1, base, 0.0f, 0.0f, 1, gmf);
                sf_gle_arm();
                BOOL b_fmt = pOutW(hdc, 'A', 1, base, 0.0f, 0.0f, 99, gmf);
                DWORD g_fmt = sf_gle_read();
                sf_gle_arm();
                BOOL b_neg = pOutW(hdc, 'A', 1, base, 0.0f, -1.0f, 1, gmf);
                DWORD g_neg = sf_gle_read();
                BOOL ok_poly = pOutW(hdc, 'A', 2, base, 0.01f, 0.1f, 1, gmf);
                int pos_m = (gmf[0].incx > 0.0f && gmf[0].bbx > 0.0f && gmf[0].bby > 0.0f);
                int isl = (pIL(base) != 0);
                while (pGE() != 0) {}
                pCL(base);
                UINT glerr = pGE();
                BOOL ok_line = pOutA(hdc, 'O', 1, base + 4, 0.01f, 0.0f, 0, NULL);
                BOOL ok_zero = pOutW(hdc, 'A', 0, base + 5, 0.0f, 0.0f, 1, NULL);
                pDL(base, 8);
                if (oldf) SelectObject(hdc, oldf);
                if (hf) DeleteObject(hf);
                pMC(NULL, NULL);
                sf_log_step(cfg, pool, 0, ++step, "wgl_font_outlines", ok_poly && ok_line && ok_zero, 0,
                            "nul=%d,bf=%d/%lu,bn=%d/%lu,pos=%d,isl=%d,err=%u",
                            b_nul, b_fmt, (unsigned long)g_fmt, b_neg, (unsigned long)g_neg, pos_m, isl, glerr);
            } else {
                sf_log_step(cfg, pool, 0, ++step, "wgl_font_outlines", 0, 0, "ctx=0");
            }
            if (rc) pDC(rc);
            if (hdc) ReleaseDC(hw, hdc);
            if (hw) DestroyWindow(hw);
        }
        if (hgl) FreeLibrary(hgl);
    }
}

static void gdi_gp_stage2(sf_config_t *cfg, const GpApi *gp, const EngDdiApi *eng) {
    const char *pool = "gdi_gp";
    if (!gp->tok) return;

    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    GpSolidFill *brush = NULL;
    gp->GetGenericFontFamilySansSerif(&fam);
    if (fam) gp->CreateFont(fam, 16.0f, 0, GP_UnitPixel, &font);
    gp->CreateSolidFill(0xFFFFFFFFu, &brush);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x11110001ULL);

        GpBitmap *bmps[3] = { NULL, NULL, NULL };
        GpGraphics *grs[3] = { NULL, NULL, NULL };
        GpPen *pens[2] = { NULL, NULL };
        GpLineGradient *lgs[2] = { NULL, NULL };
        HDC dcs[2] = { CreateCompatibleDC(NULL), CreateCompatibleDC(NULL) };
        uint32_t *dpx[2] = { NULL, NULL };
        HBITMAP dibs[2] = { make_dib32(24, 24, &dpx[0]), make_dib32(24, 24, &dpx[1]) };
        HGDIOBJ olds[2] = { NULL, NULL };
        for (int i = 0; i < 2; i++) {
            if (dcs[i] && dibs[i]) {
                olds[i] = SelectObject(dcs[i], dibs[i]);
                if (dpx[i]) memset(dpx[i], (i == 0 ? 0x33 : 0x55), 24 * 24 * 4);
            }
        }
        BYTE mbits[24 * 4];
        memset(mbits, 0xAA, sizeof(mbits));
        HBITMAP mask = CreateBitmap(24, 24, 1, 1, mbits);

        HANDLE eng_h[2] = { NULL, NULL };
        SURFOBJ_L *eng_s[2] = { NULL, NULL };
        if (eng->CreateBitmap && eng->LockSurface) {
            SIZE sz = { 16, 16 };
            for (int i = 0; i < 2; i++) {
                eng_h[i] = eng->CreateBitmap(sz, 0, 6, 1, NULL);
                if (eng_h[i]) {
                    eng_s[i] = (SURFOBJ_L *)eng->LockSurface(eng_h[i]);
                    if (eng_s[i] && eng_s[i]->pvScan0)
                        memset(eng_s[i]->pvScan0, 0, 16 * 16 * 4);
                }
            }
        }

        for (uint32_t step = 1; step <= cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 9u;
            sf_set_ctx(cfg, pool, seed, step, "stage2");

            if (op == 0) {
                int slot = (int)(sf_rng_u32(&r) % 3u);
                if (grs[slot]) { gp->DeleteGraphics(grs[slot]); grs[slot] = NULL; }
                if (bmps[slot]) { gp->DisposeImage(bmps[slot]); bmps[slot] = NULL; }
                INT w = 16 + (INT)(sf_rng_u32(&r) % 3u) * 16;
                GpStatus st = gp->CreateBitmapFromScan0(w, w, 0, GP_Fmt32bppARGB, NULL, &bmps[slot]);
                if (st == GP_Ok && bmps[slot]) {
                    gp->GetImageGraphicsContext(bmps[slot], &grs[slot]);
                    gp->BitmapSetResolution(bmps[slot], 96.0f, 96.0f);
                }
                sf_log_step(cfg, pool, seed, step, "gp_bmp_create", st, 0, "s=%d,w=%d", slot, w);
            } else if (op == 1) {
                int slot = (int)(sf_rng_u32(&r) % 3u);
                if (!bmps[slot]) gp->CreateBitmapFromScan0(32, 32, 0, GP_Fmt32bppARGB, NULL, &bmps[slot]);
                if (bmps[slot] && !grs[slot]) gp->GetImageGraphicsContext(bmps[slot], &grs[slot]);
                GpStatus st = GP_InvalidParam;
                int lit = 0;
                if (grs[slot] && font && brush) {
                    gp->ResetWorldTransform(grs[slot]);
                    gp->GraphicsClear(grs[slot], 0xFF000000u);
                    float ang = (float)(sf_rng_u32(&r) % 4u) * 45.0f;
                    gp->RotateWorldTransform(grs[slot], ang, 0);
                    gp->TranslateWorldTransform(grs[slot], 16.0f, 4.0f, 1);
                    GpRectF rc = { 0, 0, 28, 28 };
                    st = gp->DrawString(grs[slot], L"X", 1, font, &rc, NULL, brush);
                    lit = gp_count_lit(gp, bmps[slot], 0, 16, 0, 16) > 0;
                }
                sf_log_step(cfg, pool, seed, step, "gp_rot_str", st, 0, "lit=%d", lit);
            } else if (op == 2) {
                int dst = (int)(sf_rng_u32(&r) % 3u);
                int src = (dst + 1) % 3;
                if (!bmps[dst]) gp->CreateBitmapFromScan0(32, 32, 0, GP_Fmt32bppARGB, NULL, &bmps[dst]);
                if (bmps[dst] && !grs[dst]) gp->GetImageGraphicsContext(bmps[dst], &grs[dst]);
                if (!bmps[src]) {
                    gp->CreateBitmapFromScan0(32, 32, 0, GP_Fmt32bppARGB, NULL, &bmps[src]);
                    if (bmps[src]) {
                        gp->BitmapSetResolution(bmps[src], 96.0f, 96.0f);
                        gp->BitmapSetPixel(bmps[src], 0, 0, 0xFF00FF00u);
                    }
                }
                static const INT kUnits[6] = { GP_UnitPixel, GP_UnitPoint, GP_UnitInch, GP_UnitMillimeter, -1, 77 };
                INT u = kUnits[sf_rng_u32(&r) % 6u];
                GpStatus st = (grs[dst] && bmps[src])
                    ? gp->DrawImageRectRect(grs[dst], bmps[src], 0, 0, 8, 8, 0, 0, 0.25f, 0.25f, u, NULL, NULL, NULL)
                    : GP_InvalidParam;
                sf_log_step(cfg, pool, seed, step, "gp_img_unit", st, 0, "u=%d", u);
            } else if (op == 3) {
                int s = (int)(sf_rng_u32(&r) & 1u);
                if (!pens[s]) gp->CreatePen1(0xFFFF0000u, 2.0f, GP_UnitPixel, &pens[s]);
                uint32_t sub = sf_rng_u32(&r) % 4u;
                GpStatus st = GP_InvalidParam;
                if (pens[s]) {
                    if (sub == 0) {
                        GpReal d[2] = { 2.0f, 1.0f };
                        st = gp->SetPenDashArray(pens[s], d, 2);
                    } else if (sub == 1) {
                        GpReal d[2] = { 2.0f, 0.0f };
                        st = gp->SetPenDashArray(pens[s], d, 2);
                    } else if (sub == 2) {
                        GpReal c[4] = { 0.0f, 0.25f, 0.75f, 1.0f };
                        st = gp->SetPenCompoundArray(pens[s], c, 4);
                    } else {
                        GpReal c[4] = { 0.0f, 0.8f, 0.2f, 1.0f };
                        st = gp->SetPenCompoundArray(pens[s], c, 4);
                    }
                }
                sf_log_step(cfg, pool, seed, step, "gp_pen_arr", st, 0, "sub=%u", sub);
            } else if (op == 4) {
                int s = (int)(sf_rng_u32(&r) & 1u);
                if (!lgs[s]) {
                    GpPointF p1 = { 0, 0 }, p2 = { 10, 0 };
                    gp->CreateLineBrush(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 0, &lgs[s]);
                }
                int bad = (int)(sf_rng_u32(&r) & 1u);
                GpReal bf[2] = { 0.0f, 1.0f }, bp[2] = { bad ? 0.2f : 0.0f, 1.0f };
                GpStatus st = lgs[s] ? gp->SetLineBlend(lgs[s], bf, bp, 2) : GP_InvalidParam;
                sf_log_step(cfg, pool, seed, step, "gp_line_blend", st, 0, "bad=%d", bad);
            } else if (op == 5) {
                int d = (int)(sf_rng_u32(&r) & 1u);
                int s = (int)(sf_rng_u32(&r) & 1u);
                int use_mask = (int)(sf_rng_u32(&r) % 3u);
                int neg = (int)(sf_rng_u32(&r) & 1u);
                POINT pts[3] = {
                    { (LONG)(sf_rng_u32(&r) % 12u), (LONG)(sf_rng_u32(&r) % 12u) },
                    { 12 + (LONG)(sf_rng_u32(&r) % 10u), (LONG)(sf_rng_u32(&r) % 12u) },
                    { (LONG)(sf_rng_u32(&r) % 12u), 12 + (LONG)(sf_rng_u32(&r) % 10u) }
                };
                HBITMAP hm = (use_mask == 1) ? mask : ((use_mask == 2) ? dibs[0] : NULL);
                sf_gle_arm();
                BOOL ok = PlgBlt(dcs[d], pts, dcs[s], neg ? 12 : 0, 0, neg ? -12 : 12, 12, hm, 0, 0);
                sf_log_step(cfg, pool, seed, step, "plgblt_op", ok, sf_gle_read(), "m=%d,n=%d", use_mask, neg);
            } else if (op == 6) {
                int slot = (int)(sf_rng_u32(&r) % 3u);
                if (!bmps[slot]) gp->CreateBitmapFromScan0(16, 16, 0, GP_Fmt32bppARGB, NULL, &bmps[slot]);
                GpStatus st = GP_InvalidParam;
                UINT ps = 0;
                if (bmps[slot] && gp->SetPropertyItem && gp->GetPropertyItemSize) {
                    static char val[] = "p8s3";
                    GpPropItem it = { 0x010Eu, 5, 2, val };
                    st = gp->SetPropertyItem(bmps[slot], &it);
                    gp->GetPropertyItemSize(bmps[slot], 0x010Eu, &ps);
                }
                sf_log_step(cfg, pool, seed, step, "gp_propitem", st, 0, "sz=%u", ps);
            } else if (op == 7) {
                uint32_t sub = sf_rng_u32(&r) % 3u;
                if (eng_s[0] && eng_s[1] && eng->BitBlt && eng->CopyBits) {
                    RECT rc = { 0, 0, 12, 12 };
                    POINT pt = { 0, 0 };
                    BRUSHOBJ_L bo = { 0x00123456u + step, NULL, 0 };
                    BOOL ok = FALSE;
                    if (sub == 0) ok = eng->BitBlt(eng_s[0], NULL, NULL, NULL, NULL, &rc, NULL, NULL, &bo, NULL, 0xF0F0u);
                    else if (sub == 1) ok = eng->CopyBits(eng_s[1], eng_s[0], NULL, NULL, &rc, &pt);
                    else if (eng->LineTo) ok = eng->LineTo(eng_s[0], NULL, &bo, 0, 0, 12, 12, &rc, 0x0D0Du);
                    DWORD p0 = eng_s[sub == 1 ? 1 : 0]->pvScan0 ? ((DWORD *)eng_s[sub == 1 ? 1 : 0]->pvScan0)[0] : 0;
                    sf_log_step(cfg, pool, seed, step, "eng_op", ok, 0, "sub=%u,p0=%08lx", sub, (unsigned long)p0);
                } else {
                    sf_log_step(cfg, pool, seed, step, "eng_op", 0, 0, "skip=1");
                }
            } else {
                uint8_t emf[120];
                build_min_emf(emf);
                IStream *es = make_mem_stream(emf, sizeof(emf));
                GpStatus st = GP_InvalidParam;
                if (es && gp->CreateMetafileFromStream) {
                    GpImage *mf = NULL;
                    st = gp->CreateMetafileFromStream(es, &mf);
                    if (mf) gp->DisposeImage(mf);
                }
                REL(es);
                sf_log_step(cfg, pool, seed, step, "gp_mf_step", st, 0, "");
            }
        }

        for (int i = 0; i < 3; i++) {
            if (grs[i]) gp->DeleteGraphics(grs[i]);
            if (bmps[i]) gp->DisposeImage(bmps[i]);
        }
        for (int i = 0; i < 2; i++) {
            if (pens[i]) gp->DeletePen(pens[i]);
            if (lgs[i]) gp->DeleteBrush(lgs[i]);
            if (eng_s[i] && eng->UnlockSurface) eng->UnlockSurface(eng_s[i]);
            if (eng_h[i] && eng->DeleteSurface) eng->DeleteSurface(eng_h[i]);
            if (dcs[i] && olds[i]) SelectObject(dcs[i], olds[i]);
            if (dibs[i]) DeleteObject(dibs[i]);
            if (dcs[i]) DeleteDC(dcs[i]);
        }
        if (mask) DeleteObject(mask);
    }

    if (brush) gp->DeleteBrush(brush);
    if (font) gp->DeleteFont(font);
    if (fam) gp->DeleteFontFamily(fam);
}

typedef struct {
    const GpApi *gp;
    const EngDdiApi *eng;
    HDC gl_hdc;
    DWORD start_tick;
} GdiMtArg;

static DWORD WINAPI gdi_mt_worker(LPVOID arg) {
    GdiMtArg *a = (GdiMtArg *)arg;
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - a->start_tick) < 100u && iter < 400) {
        iter++;
        if (a->gp->tok) {
            GpBitmap *b = NULL;
            if (a->gp->CreateBitmapFromScan0(16, 16, 0, GP_Fmt32bppARGB, NULL, &b) == GP_Ok && b) {
                GpGraphics *g = NULL;
                if (a->gp->GetImageGraphicsContext(b, &g) == GP_Ok && g) {
                    a->gp->GraphicsClear(g, 0xFF112233u);
                    a->gp->DeleteGraphics(g);
                }
                a->gp->DisposeImage(b);
            }
        }
        if (a->gl_hdc && (iter & 7u) == 0) {
            SwapBuffers(a->gl_hdc);
        }
        if (a->eng->CreateBitmap && a->eng->LockSurface && a->eng->BitBlt && (iter & 3u) == 0) {
            SIZE sz = { 8, 8 };
            HANDLE h = a->eng->CreateBitmap(sz, 0, 6, 1, NULL);
            SURFOBJ_L *s = h ? (SURFOBJ_L *)a->eng->LockSurface(h) : NULL;
            if (s) {
                RECT rc = { 0, 0, 8, 8 };
                BRUSHOBJ_L bo = { 0x00AABBCCu, NULL, 0 };
                a->eng->BitBlt(s, NULL, NULL, NULL, NULL, &rc, NULL, NULL, &bo, NULL, 0xF0F0u);
                if (a->eng->UnlockSurface) a->eng->UnlockSurface(s);
            }
            if (h && a->eng->DeleteSurface) a->eng->DeleteSurface(h);
        }
    }
    return 0;
}

static void gdi_gp_stage3(sf_config_t *cfg, const GpApi *gp, const EngDdiApi *eng) {
    const char *pool = "gdi_gp";
    /* Stage 3A: mutated EMF blobs fed to GDI+ Metafile + GDI SetEnhMetaFileBits */
    uint8_t base_emf[120];
    build_min_emf(base_emf);
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A010001ULL);
        for (uint32_t m = 1; m <= 4; m++) {
            uint8_t buf[256];
            memcpy(buf, base_emf, sizeof(base_emf));
            size_t len = sf_mutate_blob(&r, buf, sizeof(base_emf), sizeof(buf));
            GpStatus st = GP_InvalidParam;
            if (gp->tok && gp->CreateMetafileFromStream) {
                IStream *es = make_mem_stream(buf, len);
                if (es) {
                    GpImage *mf = NULL;
                    st = gp->CreateMetafileFromStream(es, &mf);
                    if (mf) gp->DisposeImage(mf);
                    IStream_Release(es);
                }
            }
            HENHMETAFILE hemf = SetEnhMetaFileBits((UINT)len, buf);
            int gdi_ok = (hemf != NULL);
            if (hemf) DeleteEnhMetaFile(hemf);
            sf_log_step(cfg, pool, seed, 3000u + m, "mut_emf", st, 0, "gdi=%d", gdi_ok);
        }
    }

    /* Stage 3B: 100ms MT concurrency stress (GDI+ + EngBitBlt + cross-thread SwapBuffers) */
    HWND hw = CreateWindowExA(0, "STATIC", "p8s3_glmt", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    HDC hdc = hw ? GetDC(hw) : NULL;
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    HGLRC rc = NULL;
    typedef HGLRC (WINAPI *pCC_t)(HDC);
    typedef BOOL  (WINAPI *pDC_t)(HGLRC);
    typedef BOOL  (WINAPI *pMC_t)(HDC, HGLRC);
    pCC_t pCC = hgl ? (pCC_t)(void *)GetProcAddress(hgl, "wglCreateContext") : NULL;
    pDC_t pDC = hgl ? (pDC_t)(void *)GetProcAddress(hgl, "wglDeleteContext") : NULL;
    pMC_t pMC = hgl ? (pMC_t)(void *)GetProcAddress(hgl, "wglMakeCurrent") : NULL;
    if (hdc && pCC && pMC) {
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
        int pf = ChoosePixelFormat(hdc, &pfd);
        if (pf > 0 && SetPixelFormat(hdc, pf, &pfd)) {
            rc = pCC(hdc);
            if (rc) pMC(hdc, rc);
        }
    }

    GdiMtArg mt = { gp, eng, rc ? hdc : NULL, GetTickCount() };
    HANDLE ths[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, gdi_mt_worker, &mt, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    if (rc && pMC && pDC) { pMC(NULL, NULL); pDC(rc); }
    if (hgl) FreeLibrary(hgl);
    if (hdc) ReleaseDC(hw, hdc);
    if (hw) DestroyWindow(hw);
    sf_log_step(cfg, pool, 0, 9999u, "mt_stress", 0, 0, "ok=1");
}

static void run_pool_gdi_gp(sf_config_t *cfg) {
    GpApi gp;
    EngDdiApi eng;
    gp_load(&gp);
    eng_load(&eng);
    if (sf_stage_enabled(cfg, SF_STAGE_1)) gdi_gp_stage1(cfg, &gp, &eng);
    if (sf_stage_enabled(cfg, SF_STAGE_2)) gdi_gp_stage2(cfg, &gp, &eng);
    if (sf_stage_enabled(cfg, SF_STAGE_3)) gdi_gp_stage3(cfg, &gp, &eng);
    gp_unload(&gp);
}

/* ============================================================================
 * POOL 2: wic_dwrite
 * Covers: wic.cpp, wic_codecs.cpp, wic_formats.cpp, wic_meta.cpp,
 *         dwrite.cpp, dwrite_tables.cpp, dwrite_layout.cpp, xps.cpp
 * ============================================================================ */

static const GUID kCLSID_WICImagingFactory2 = { 0x317d06e8, 0x5f24, 0x433d, { 0xbd, 0xf7, 0x79, 0xce, 0x68, 0xd8, 0xab, 0xc2 } };
static const GUID kIID_IWICImagingFactory2  = { 0x7b816b45, 0x1996, 0x4476, { 0xb1, 0x32, 0xde, 0x9e, 0x24, 0x7c, 0x8a, 0xf0 } };
static const GUID kIID_IWICComponentFactory = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID kIID_IWICPersistStream    = { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };
static const GUID kFMT_Ifd       = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID kFMT_App1      = { 0x8fd3dfc3, 0xf951, 0x492b, { 0x81, 0x7f, 0x69, 0xc2, 0xe6, 0xd9, 0xa5, 0xb0 } };
static const GUID kFMT_APE       = { 0x32e05614, 0x05a4, 0x458e, { 0x9c, 0x9b, 0x2c, 0x85, 0x2d, 0x26, 0x1e, 0x55 } };
static const GUID kFMT_ChunktEXt = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };
static const GUID kIID_ID2D1Factory1_L      = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_IDWriteFactory5_L    = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID kIID_IDWriteFontFace4_L   = { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };
static const GUID kIID_IDWriteFontFace7_L   = { 0x3945b85b, 0xbc95, 0x40f7, { 0xb7, 0x2c, 0x8b, 0x73, 0xbf, 0xc7, 0xe1, 0x3b } };
static const GUID kIID_IDWriteTextRenderer_L = { 0xef8a8135, 0x5cc6, 0x45fe, { 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19 } };
static const GUID kCLSID_XpsOMFactory       = { 0xe974d26d, 0x3d9b, 0x4d47, { 0x88, 0xcc, 0x38, 0x72, 0xf2, 0xdc, 0x35, 0x85 } };
static const GUID kIID_IXpsOMFactory        = { 0xf9b2a685, 0xa50d, 0x4fc2, { 0xb7, 0x64, 0xb5, 0x6e, 0x09, 0x3e, 0xa0, 0xca } };
static const GUID kIID_IXpsOMFactory1       = { 0x0a91b617, 0xd612, 0x4181, { 0xbf, 0x7c, 0xbe, 0x58, 0x24, 0xe9, 0xcc, 0x8f } };

/* Hostile IWICColorContext mock returning got > cb */
typedef struct { const void *vtbl; LONG refs; } HostileCC;
static HRESULT WINAPI hcc_QI(HostileCC *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG   WINAPI hcc_AR(HostileCC *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI hcc_Rel(HostileCC *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI hcc_InitF(HostileCC *s, LPCWSTR f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI hcc_InitM(HostileCC *s, const BYTE *b, UINT n) { (void)s; (void)b; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI hcc_InitE(HostileCC *s, UINT c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI hcc_GetTy(HostileCC *s, WICColorContextType *t) { (void)s; *t = WICColorContextProfile; return S_OK; }
static HRESULT WINAPI hcc_GetProf(HostileCC *s, UINT cb, BYTE *buf, UINT *act) {
    (void)s;
    if (!buf) { *act = 16; return S_OK; }
    memset(buf, 0x41, cb);
    *act = cb + 64;
    return S_OK;
}
static HRESULT WINAPI hcc_GetExif(HostileCC *s, UINT *v) { (void)s; *v = 0; return E_NOTIMPL; }
static const void *const g_hcc_vtbl[9] = {
    (void *)hcc_QI, (void *)hcc_AR, (void *)hcc_Rel, (void *)hcc_InitF,
    (void *)hcc_InitM, (void *)hcc_InitE, (void *)hcc_GetTy, (void *)hcc_GetProf, (void *)hcc_GetExif
};

typedef struct { uint32_t format, alphaMode; } D2D_PF_M;
typedef struct { D2D_PF_M PixelFormat; float DpiX, DpiY, Top, Left; uint32_t PixelWidth, PixelHeight; } WIC_IEP_M;

/* Minimal embedded OpenType color fonts: COLRv1+CPAL and SVG+sbix+CBDT */
static size_t build_colrv1_ttf(uint8_t *buf, size_t cap) {
    uint8_t head[54]; memset(head, 0, sizeof(head));
    wr32_be(head + 0, 0x00010000u); wr32_be(head + 12, 0x5F0F3CF5u); wr16_be(head + 18, 1000);
    uint8_t hhea[36]; memset(hhea, 0, sizeof(hhea));
    wr32_be(hhea + 0, 0x00010000u); wr16_be(hhea + 4, 800); wr16_be(hhea + 6, (uint16_t)-200); wr16_be(hhea + 34, 5);
    uint8_t maxp[32]; memset(maxp, 0, sizeof(maxp));
    wr32_be(maxp + 0, 0x00010000u); wr16_be(maxp + 4, 5);
    uint8_t hmtx[20]; memset(hmtx, 0, sizeof(hmtx));
    for (int i = 0; i < 5; i++) wr16_be(hmtx + i * 4, 500);
    uint8_t loca[12]; memset(loca, 0, sizeof(loca));
    uint8_t glyf[4];  memset(glyf, 0, sizeof(glyf));
    uint8_t cmap[44]; memset(cmap, 0, sizeof(cmap));
    wr16_be(cmap + 2, 1); wr16_be(cmap + 4, 3); wr16_be(cmap + 6, 1); wr32_be(cmap + 8, 12);
    wr16_be(cmap + 12, 4); wr16_be(cmap + 14, 32); wr16_be(cmap + 18, 4); wr16_be(cmap + 20, 2); wr16_be(cmap + 22, 1);
    wr16_be(cmap + 26, 'C'); wr16_be(cmap + 28, 0xFFFFu);
    wr16_be(cmap + 32, 'A'); wr16_be(cmap + 34, 0xFFFFu);
    wr16_be(cmap + 36, (uint16_t)(1 - 'A')); wr16_be(cmap + 38, 1);
    uint8_t name_t[16]; memset(name_t, 0, sizeof(name_t));
    uint8_t cpal[22]; memset(cpal, 0, sizeof(cpal));
    wr16_be(cpal + 2, 2); wr16_be(cpal + 4, 1); wr16_be(cpal + 6, 2); wr32_be(cpal + 8, 14);
    cpal[14] = 0; cpal[15] = 0; cpal[16] = 255; cpal[17] = 255;
    cpal[18] = 255; cpal[19] = 0; cpal[20] = 0; cpal[21] = 255;
    uint8_t colr[148]; memset(colr, 0, sizeof(colr));
    wr16_be(colr + 0, 1); wr32_be(colr + 14, 34); wr32_be(colr + 18, 128);
    wr32_be(colr + 34, 4);
    wr16_be(colr + 38, 1); wr32_be(colr + 40, 28);
    wr16_be(colr + 44, 2); wr32_be(colr + 46, 44);
    wr16_be(colr + 50, 3); wr32_be(colr + 52, 60);
    wr16_be(colr + 56, 4); wr32_be(colr + 58, 72);
    colr[62] = 4; wr24_be(colr + 63, 50); wr16_be(colr + 70, 1000); wr16_be(colr + 76, 500);
    colr[78] = 6; wr24_be(colr + 79, 34); wr16_be(colr + 82, 100); wr16_be(colr + 84, 200); wr16_be(colr + 86, 50);
    wr16_be(colr + 88, 300); wr16_be(colr + 90, 400); wr16_be(colr + 92, 250);
    colr[94] = 8; wr24_be(colr + 95, 18); wr16_be(colr + 98, 500); wr16_be(colr + 100, 500); wr16_be(colr + 104, 0x4000u);
    colr[106] = 1; colr[107] = 2; wr32_be(colr + 108, 0);
    colr[112] = 1; wr16_be(colr + 113, 2);
    wr16_be(colr + 115, 0); wr16_be(colr + 117, 0); wr16_be(colr + 119, 0x4000u);
    wr16_be(colr + 121, 0x4000u); wr16_be(colr + 123, 1); wr16_be(colr + 125, 0x2000u);
    wr32_be(colr + 128, 2); wr32_be(colr + 132, 12); wr32_be(colr + 136, 12);
    colr[140] = 2; wr16_be(colr + 141, 0); wr16_be(colr + 143, 0x4000u);

    struct { const char *tag; const uint8_t *data; size_t len; } tbls[10] = {
        { "COLR", colr, sizeof(colr) }, { "CPAL", cpal, sizeof(cpal) },
        { "cmap", cmap, sizeof(cmap) }, { "glyf", glyf, sizeof(glyf) },
        { "head", head, sizeof(head) }, { "hhea", hhea, sizeof(hhea) },
        { "hmtx", hmtx, sizeof(hmtx) }, { "loca", loca, sizeof(loca) },
        { "maxp", maxp, sizeof(maxp) }, { "name", name_t, sizeof(name_t) },
    };
    size_t off = (12u + 10u * 16u + 3u) & ~(size_t)3u;
    if (off > cap) return 0;
    memset(buf, 0, cap);
    wr32_be(buf + 0, 0x00010000u); wr16_be(buf + 4, 10);
    wr16_be(buf + 6, 128); wr16_be(buf + 8, 3); wr16_be(buf + 10, 32);
    for (int i = 0; i < 10; i++) {
        uint8_t *d = buf + 12 + i * 16;
        memcpy(d, tbls[i].tag, 4);
        wr32_be(d + 8, (uint32_t)off);
        wr32_be(d + 12, (uint32_t)tbls[i].len);
        if (off + tbls[i].len > cap) return 0;
        memcpy(buf + off, tbls[i].data, tbls[i].len);
        off = (off + tbls[i].len + 3u) & ~(size_t)3u;
    }
    return off;
}

static size_t build_svg_cbdt_ttf(uint8_t *buf, size_t cap) {
    static const uint8_t k_mini_png[] = {
        0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
        0x00,0x00,0x00,0x0d,'I','H','D','R',
        0x00,0x00,0x00,0x02, 0x00,0x00,0x00,0x02, 0x08,0x06,0x00,0x00,0x00,
        0x72,0xb6,0x0d,0x24,
        0x00,0x00,0x00,0x00,'I','E','N','D', 0xae,0x42,0x60,0x82
    };
    static const char svg1[] = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";
    static const char svg2[] = "<svg><circle r=\"5\"/></svg>";
    size_t svg1_len = sizeof(svg1) - 1, svg2_len = sizeof(svg2) - 1;
    uint8_t svg2_gz[10 + 5 + 26 + 8];
    uint8_t gz_hdr[15] = { 0x1f,0x8b,0x08,0x00, 0,0,0,0, 0,0x03, 0x01, 26,0x00, (uint8_t)~26u,0xff };
    memcpy(svg2_gz, gz_hdr, 15);
    memcpy(svg2_gz + 15, svg2, svg2_len);
    uint32_t crc = calc_crc32((const uint8_t *)svg2, svg2_len);
    wr32_le(svg2_gz + 15 + svg2_len, crc);
    wr32_le(svg2_gz + 19 + svg2_len, (uint32_t)svg2_len);

    uint8_t head[54]; memset(head, 0, sizeof(head));
    wr32_be(head + 0, 0x00010000u); wr32_be(head + 12, 0x5F0F3CF5u);
    wr16_be(head + 18, 1000); wr16_be(head + 40, 1000); wr16_be(head + 42, 1000);
    uint8_t hhea[36]; memset(hhea, 0, sizeof(hhea));
    wr32_be(hhea + 0, 0x00010000u); wr16_be(hhea + 4, 800); wr16_be(hhea + 6, (uint16_t)-200); wr16_be(hhea + 34, 3);
    uint8_t maxp[32]; memset(maxp, 0, sizeof(maxp));
    wr32_be(maxp + 0, 0x00010000u); wr16_be(maxp + 4, 3);
    uint8_t hmtx[12]; memset(hmtx, 0, sizeof(hmtx));
    for (int i = 0; i < 3; i++) wr16_be(hmtx + i * 4, 600);
    uint8_t loca[8]; memset(loca, 0, sizeof(loca));
    uint8_t glyf[4]; memset(glyf, 0, sizeof(glyf));
    uint8_t post[32]; memset(post, 0, sizeof(post)); wr32_be(post + 0, 0x00030000u);
    uint8_t cmap[44]; memset(cmap, 0, sizeof(cmap));
    wr16_be(cmap + 2, 1); wr16_be(cmap + 4, 3); wr16_be(cmap + 6, 1); wr32_be(cmap + 8, 12);
    wr16_be(cmap + 12, 4); wr16_be(cmap + 14, 32); wr16_be(cmap + 18, 4); wr16_be(cmap + 20, 4); wr16_be(cmap + 22, 1);
    wr16_be(cmap + 26, 66); wr16_be(cmap + 28, 0xFFFFu);
    wr16_be(cmap + 32, 65); wr16_be(cmap + 34, 0xFFFFu);
    wr16_be(cmap + 36, (uint16_t)(1 - 65)); wr16_be(cmap + 38, 1);
    uint8_t name_t[36]; memset(name_t, 0, sizeof(name_t));
    wr16_be(name_t + 2, 1); wr16_be(name_t + 4, 18);
    wr16_be(name_t + 6, 3); wr16_be(name_t + 8, 1); wr16_be(name_t + 10, 0x0409);
    wr16_be(name_t + 12, 1); wr16_be(name_t + 14, 18);
    const char *fn = "TestColor";
    for (int i = 0; i < 9; i++) wr16_be(name_t + 18 + i * 2, (uint16_t)fn[i]);

    uint8_t svg_tbl[320]; memset(svg_tbl, 0, sizeof(svg_tbl));
    wr32_be(svg_tbl + 2, 10);
    wr16_be(svg_tbl + 10, 2);
    uint32_t d1_off = 2 + 2 * 12, d2_off = d1_off + (uint32_t)svg1_len;
    wr16_be(svg_tbl + 12, 1); wr16_be(svg_tbl + 14, 1); wr32_be(svg_tbl + 16, d1_off); wr32_be(svg_tbl + 20, (uint32_t)svg1_len);
    wr16_be(svg_tbl + 24, 2); wr16_be(svg_tbl + 26, 2); wr32_be(svg_tbl + 28, d2_off); wr32_be(svg_tbl + 32, (uint32_t)sizeof(svg2_gz));
    memcpy(svg_tbl + 10 + d1_off, svg1, svg1_len);
    memcpy(svg_tbl + 10 + d2_off, svg2_gz, sizeof(svg2_gz));
    size_t svg_sz = 10 + d2_off + sizeof(svg2_gz);

    static const uint8_t k_mini_jpg[4] = { 0xFF, 0xD8, 0xFF, 0xD9 };
    uint8_t sbix_tbl[192]; memset(sbix_tbl, 0, sizeof(sbix_tbl));
    wr16_be(sbix_tbl + 0, 1); wr16_be(sbix_tbl + 2, 1); wr32_be(sbix_tbl + 4, 1); wr32_be(sbix_tbl + 8, 12);
    wr16_be(sbix_tbl + 12, 64); wr16_be(sbix_tbl + 14, 72);
    uint32_t g1_off = 20, g1_end = g1_off + 8 + (uint32_t)sizeof(k_mini_png), g2_end = g1_end + 8 + 4;
    wr32_be(sbix_tbl + 16, g1_off); wr32_be(sbix_tbl + 20, g1_off);
    wr32_be(sbix_tbl + 24, g1_end); wr32_be(sbix_tbl + 28, g2_end);
    wr16_be(sbix_tbl + 32, 2); wr16_be(sbix_tbl + 34, (uint16_t)-3);
    memcpy(sbix_tbl + 36, "png ", 4); memcpy(sbix_tbl + 40, k_mini_png, sizeof(k_mini_png));
    memcpy(sbix_tbl + 12 + g1_end + 4, "jpg ", 4); memcpy(sbix_tbl + 12 + g1_end + 8, k_mini_jpg, 4);
    size_t sbix_sz = 12 + g2_end;

    uint8_t cblc_tbl[80]; memset(cblc_tbl, 0, sizeof(cblc_tbl));
    wr32_be(cblc_tbl + 0, 0x00030000u); wr32_be(cblc_tbl + 4, 1);
    wr32_be(cblc_tbl + 8, 56); wr32_be(cblc_tbl + 16, 1);
    wr16_be(cblc_tbl + 48, 2); wr16_be(cblc_tbl + 50, 2);
    cblc_tbl[52] = 64; cblc_tbl[53] = 64; cblc_tbl[54] = 32;
    wr16_be(cblc_tbl + 56, 2); wr16_be(cblc_tbl + 58, 2); wr32_be(cblc_tbl + 60, 8);
    wr16_be(cblc_tbl + 64, 1); wr16_be(cblc_tbl + 66, 17); wr32_be(cblc_tbl + 68, 4);
    wr32_be(cblc_tbl + 76, (uint32_t)(5 + 4 + sizeof(k_mini_png)));

    uint8_t cbdt_tbl[80]; memset(cbdt_tbl, 0, sizeof(cbdt_tbl));
    wr32_be(cbdt_tbl + 0, 0x00030000u);
    cbdt_tbl[4] = 2; cbdt_tbl[5] = 2; cbdt_tbl[6] = 1; cbdt_tbl[7] = 2; cbdt_tbl[8] = 3;
    wr32_be(cbdt_tbl + 9, (uint32_t)sizeof(k_mini_png));
    memcpy(cbdt_tbl + 13, k_mini_png, sizeof(k_mini_png));
    size_t cbdt_sz = 13 + sizeof(k_mini_png);

    struct { const char *tag; const uint8_t *data; size_t len; } tbls[13] = {
        { "CBDT", cbdt_tbl, cbdt_sz }, { "CBLC", cblc_tbl, sizeof(cblc_tbl) },
        { "SVG ", svg_tbl, svg_sz },   { "cmap", cmap, sizeof(cmap) },
        { "glyf", glyf, sizeof(glyf) },{ "head", head, sizeof(head) },
        { "hhea", hhea, sizeof(hhea) },{ "hmtx", hmtx, sizeof(hmtx) },
        { "loca", loca, sizeof(loca) },{ "maxp", maxp, sizeof(maxp) },
        { "name", name_t, sizeof(name_t) }, { "post", post, sizeof(post) },
        { "sbix", sbix_tbl, sbix_sz },
    };
    size_t off = 12u + 13u * 16u;
    if (off > cap) return 0;
    memset(buf, 0, cap);
    wr32_be(buf + 0, 0x00010000u); wr16_be(buf + 4, 13);
    wr16_be(buf + 6, 128); wr16_be(buf + 8, 3); wr16_be(buf + 10, 80);
    for (int i = 0; i < 13; i++) {
        uint8_t *d = buf + 12 + i * 16;
        memcpy(d, tbls[i].tag, 4);
        wr32_be(d + 8, (uint32_t)off);
        wr32_be(d + 12, (uint32_t)tbls[i].len);
        if (off + tbls[i].len > cap) return 0;
        memcpy(buf + off, tbls[i].data, tbls[i].len);
        off = (off + tbls[i].len + 3u) & ~(size_t)3u;
    }
    return off;
}

typedef struct {
    const void *imageData;
    uint32_t imageDataSize, uniqueDataId, pixelsPerEm, pixelW, pixelH;
    int32_t hLX, hLY, hRX, hRY, vTX, vTY, vBX, vBY;
} DW_GID_L;

typedef struct { float r, g, b, a; } DW_COLF_L;
typedef struct { DW_COLF_L value; UINT16 paletteEntryIndex; float alphaMultiplier; int colorAttributes; } DW_PCOL_L;
typedef struct { float position; DW_COLF_L color; } DW_GSTOP_L;
typedef struct {
    int paintType;
    union {
        struct { UINT32 childCount; } layers;
        struct { UINT32 glyphIndex; DW_PCOL_L color; } solidGlyph;
        DW_PCOL_L solid;
        struct { UINT32 extendMode, gradientStopCount; float x0, y0, x1, y1, x2, y2; } linearGradient;
        struct { UINT32 extendMode, gradientStopCount; float x0, y0, r0, x1, y1, r1; } radialGradient;
        struct { UINT32 extendMode, gradientStopCount; float cx, cy, startAngle, endAngle; } sweepGradient;
        UINT32 raw[8];
    } paint;
} DW_PELEM_L;

/* Minimal IDWriteTextRenderer for SetNumberSubstitution check */
typedef struct {
    void *fontFace; float fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const float *glyphAdvances; const void *glyphOffsets;
    BOOL isSideways; UINT32 bidiLevel;
} DW_GRUN_L;
typedef struct {
    const WCHAR *localeName; const WCHAR *string; UINT32 stringLength;
    const UINT16 *clusterMap; UINT32 textPosition;
} DW_GRUND_L;
typedef struct {
    const void *vtbl; LONG refs; int runs, digit_runs; UINT16 got[3]; void *face;
} DigitRenderer;

static HRESULT WINAPI dr_qi(void *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IDWriteTextRenderer_L)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dr_ar(void *s) { return (ULONG)InterlockedIncrement(&((DigitRenderer *)s)->refs); }
static ULONG WINAPI dr_rel(void *s) { return (ULONG)InterlockedDecrement(&((DigitRenderer *)s)->refs); }
static HRESULT WINAPI dr_snap(void *s, void *c, BOOL *d) { (void)s; (void)c; *d = TRUE; return S_OK; }
static HRESULT WINAPI dr_xf(void *s, void *c, void *m) { float id[6] = { 1,0,0,1,0,0 }; (void)s; (void)c; memcpy(m, id, sizeof(id)); return S_OK; }
static HRESULT WINAPI dr_ppd(void *s, void *c, float *p) { (void)s; (void)c; *p = 1.0f; return S_OK; }
static HRESULT WINAPI dr_draw(void *s, void *c, float x, float y, int mm, const DW_GRUN_L *run, const DW_GRUND_L *desc, IUnknown *ef) {
    DigitRenderer *r = (DigitRenderer *)s;
    (void)c; (void)x; (void)y; (void)mm; (void)ef;
    r->runs++;
    if (desc && desc->string && desc->stringLength >= 3 && run && run->glyphCount >= 3 && run->fontFace) {
        for (UINT32 i = 0; i + 3 <= desc->stringLength; i++) {
            if (desc->string[i] == L'1' && desc->string[i + 1] == L'2' && desc->string[i + 2] == L'3') {
                UINT16 g0 = desc->clusterMap ? desc->clusterMap[i] : (UINT16)i;
                UINT16 g1 = desc->clusterMap ? desc->clusterMap[i + 1] : (UINT16)(i + 1);
                UINT16 g2 = desc->clusterMap ? desc->clusterMap[i + 2] : (UINT16)(i + 2);
                if (g0 < run->glyphCount && g1 < run->glyphCount && g2 < run->glyphCount) {
                    r->got[0] = run->glyphIndices[g0];
                    r->got[1] = run->glyphIndices[g1];
                    r->got[2] = run->glyphIndices[g2];
                    if (r->face) IUnknown_Release((IUnknown *)r->face);
                    r->face = run->fontFace;
                    IUnknown_AddRef((IUnknown *)r->face);
                    r->digit_runs++;
                }
                break;
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI dr_ul(void *s, void *c, float x, float y, const void *u, IUnknown *e) { (void)s; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT WINAPI dr_st(void *s, void *c, float x, float y, const void *u, IUnknown *e) { (void)s; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT WINAPI dr_io(void *s, void *c, float x, float y, void *o, BOOL sw, BOOL rl, IUnknown *e) { (void)s; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rl; (void)e; return S_OK; }
static const void *const g_dr_vtbl[10] = {
    (void *)dr_qi, (void *)dr_ar, (void *)dr_rel, (void *)dr_snap, (void *)dr_xf, (void *)dr_ppd,
    (void *)dr_draw, (void *)dr_ul, (void *)dr_st, (void *)dr_io
};

/* TIFF builders for Stage 3A (1bpp tiled, 4bpp tiled indexed, PackBits, LZW) */
static void wr_tiff_tag(uint8_t *e, uint16_t tag, uint16_t type, uint32_t cnt, uint32_t val) {
    wr16_le(e, tag); wr16_le(e + 2, type); wr32_le(e + 4, cnt); wr32_le(e + 8, val);
}

static size_t build_tiff_1bpp_tiled(uint8_t *buf, size_t cap) {
    if (cap < 300) return 0;
    memset(buf, 0, 300);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 9);
    uint8_t *e = buf + 10;
    wr_tiff_tag(e + 0*12, 256, 4, 1, 24);
    wr_tiff_tag(e + 1*12, 257, 4, 1, 20);
    wr_tiff_tag(e + 2*12, 258, 3, 1, 1);
    wr_tiff_tag(e + 3*12, 259, 3, 1, 1);
    wr_tiff_tag(e + 4*12, 262, 3, 1, 1);
    wr_tiff_tag(e + 5*12, 322, 4, 1, 16);
    wr_tiff_tag(e + 6*12, 323, 4, 1, 16);
    wr_tiff_tag(e + 7*12, 324, 4, 4, 128);
    wr_tiff_tag(e + 8*12, 325, 4, 4, 144);
    static const uint8_t fills[4] = { 0xAA, 0x55, 0xF0, 0x0F };
    for (int t = 0; t < 4; t++) {
        wr32_le(buf + 128 + 4 * t, 160u + (uint32_t)t * 32u);
        wr32_le(buf + 144 + 4 * t, 32u);
        memset(buf + 160 + t * 32, fills[t], 32);
    }
    return 160 + 4 * 32;
}

static size_t build_tiff_4bpp_tiled(uint8_t *buf, size_t cap) {
    if (cap < 300) return 0;
    memset(buf, 0, 300);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 9);
    uint8_t *e = buf + 10;
    wr_tiff_tag(e + 0*12, 256, 4, 1, 12);
    wr_tiff_tag(e + 1*12, 257, 4, 1, 10);
    wr_tiff_tag(e + 2*12, 258, 3, 1, 4);
    wr_tiff_tag(e + 3*12, 259, 3, 1, 1);
    wr_tiff_tag(e + 4*12, 262, 3, 1, 3);
    wr_tiff_tag(e + 5*12, 322, 4, 1, 8);
    wr_tiff_tag(e + 6*12, 323, 4, 1, 8);
    wr_tiff_tag(e + 7*12, 324, 4, 4, 128);
    wr_tiff_tag(e + 8*12, 325, 4, 4, 144);
    static const uint8_t fills[4] = { 0x12, 0x34, 0x56, 0x78 };
    for (int t = 0; t < 4; t++) {
        wr32_le(buf + 128 + 4 * t, 160u + (uint32_t)t * 32u);
        wr32_le(buf + 144 + 4 * t, 32u);
        memset(buf + 160 + t * 32, fills[t], 32);
    }
    return 160 + 4 * 32;
}

static size_t build_tiff_packbits(uint8_t *buf, size_t cap) {
    if (cap < 160) return 0;
    memset(buf, 0, 160);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 7);
    uint8_t *e = buf + 10;
    wr_tiff_tag(e + 0*12, 256, 4, 1, 4);
    wr_tiff_tag(e + 1*12, 257, 4, 1, 4);
    wr_tiff_tag(e + 2*12, 258, 3, 1, 8);
    wr_tiff_tag(e + 3*12, 259, 3, 1, 32773); /* PackBits */
    wr_tiff_tag(e + 4*12, 262, 3, 1, 1);
    wr_tiff_tag(e + 5*12, 273, 4, 1, 128);
    wr_tiff_tag(e + 6*12, 279, 4, 1, 8);
    for (int y = 0; y < 4; y++) { buf[128 + y * 2] = 0xFDu; buf[128 + y * 2 + 1] = (uint8_t)(0x40 + y * 16); }
    return 140;
}

static size_t build_tiff_lzw(uint8_t *buf, size_t cap) {
    if (cap < 160) return 0;
    memset(buf, 0, 160);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 7);
    uint8_t *e = buf + 10;
    wr_tiff_tag(e + 0*12, 256, 4, 1, 4);
    wr_tiff_tag(e + 1*12, 257, 4, 1, 1);
    wr_tiff_tag(e + 2*12, 258, 3, 1, 8);
    wr_tiff_tag(e + 3*12, 259, 3, 1, 5); /* LZW */
    wr_tiff_tag(e + 4*12, 262, 3, 1, 1);
    wr_tiff_tag(e + 5*12, 273, 4, 1, 128);
    /* MSB-first 9-bit codes: 256(clear), 0x11, 0x22, 0x33, 0x44, 257(EOI) = 54 bits = 7 bytes */
    static const uint16_t codes[6] = { 256, 0x11, 0x22, 0x33, 0x44, 257 };
    uint32_t bitbuf = 0; int nbits = 0; size_t pos = 128;
    for (int i = 0; i < 6; i++) {
        bitbuf = (bitbuf << 9) | codes[i];
        nbits += 9;
        while (nbits >= 8) {
            nbits -= 8;
            buf[pos++] = (uint8_t)((bitbuf >> nbits) & 0xFFu);
        }
    }
    if (nbits > 0) buf[pos++] = (uint8_t)((bitbuf << (8 - nbits)) & 0xFFu);
    wr_tiff_tag(e + 6*12, 279, 4, 1, (uint32_t)(pos - 128));
    return pos + 4;
}

typedef struct {
    IWICImagingFactory *wic;
    void *wic_cf;
    void *wic2;
    HMODULE hwic;
    HRESULT (WINAPI *GetMetaSize)(const GUID *, IUnknown *, ULARGE_INTEGER *);
    HRESULT (WINAPI *MatchMeta)(const GUID *, const GUID *, IStream *, GUID *);
    HRESULT (WINAPI *SerMeta)(const GUID *, IUnknown *, DWORD, IStream *);
    HMODULE hdw;
    void *dw_fac5;
    void *dw_mem_ldr;
    HMODULE hxps;
    HRESULT (WINAPI *XpsSender)(HANDLE, void **);
    HRESULT (WINAPI *XpsReceiver)(HANDLE, void **);
    HMODULE hd2d, hd3d;
    ID2D1Factory1 *d2d_fac;
    ID3D11Device *d3d;
    ID3D11DeviceContext *d3dctx;
    IDXGIDevice *dxgi;
    ID2D1Device *d2d_dev;
    ID2D1DeviceContext *d2d_dc;
    WCHAR tmp_dir[MAX_PATH];
} WicDwCtx;

static void wic_dw_init(WicDwCtx *c) {
    memset(c, 0, sizeof(*c));
    sf_make_temp_dir(c->tmp_dir, MAX_PATH, L"p8s3_wd");
    c->hwic = LoadLibraryA("windowscodecs.dll");
    if (c->hwic) {
        c->GetMetaSize = (HRESULT (WINAPI *)(const GUID *, IUnknown *, ULARGE_INTEGER *))(void *)GetProcAddress(c->hwic, "WICGetMetadataContentSize");
        c->MatchMeta   = (HRESULT (WINAPI *)(const GUID *, const GUID *, IStream *, GUID *))(void *)GetProcAddress(c->hwic, "WICMatchMetadataContent");
        c->SerMeta     = (HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, IStream *))(void *)GetProcAddress(c->hwic, "WICSerializeMetadataContent");
    }
    CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&c->wic);
    if (c->wic) IUnknown_QueryInterface((IUnknown *)c->wic, &kIID_IWICComponentFactory, &c->wic_cf);
    CoCreateInstance(&kCLSID_WICImagingFactory2, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory2, &c->wic2);

    c->hdw = LoadLibraryA("dwrite.dll");
    if (c->hdw) {
        typedef HRESULT (WINAPI *dw_cf_t)(int, REFIID, void **);
        dw_cf_t pDW = (dw_cf_t)(void *)GetProcAddress(c->hdw, "DWriteCreateFactory");
        if (pDW && SUCCEEDED(pDW(0, &kIID_IDWriteFactory5_L, &c->dw_fac5)) && c->dw_fac5) {
            typedef HRESULT (WINAPI *cm_t)(void *, void **);
            typedef HRESULT (WINAPI *reg_t)(void *, void *);
            if (SUCCEEDED(((cm_t)SLOT(c->dw_fac5, 44))(c->dw_fac5, &c->dw_mem_ldr)) && c->dw_mem_ldr) {
                ((reg_t)SLOT(c->dw_fac5, 13))(c->dw_fac5, c->dw_mem_ldr);
            }
        }
    }

    c->hxps = LoadLibraryA("xpssvcs.dll");
    if (c->hxps) {
        c->XpsSender   = (HRESULT (WINAPI *)(HANDLE, void **))(void *)GetProcAddress(c->hxps, "CreateStreamSenderOnFileHandle");
        c->XpsReceiver = (HRESULT (WINAPI *)(HANDLE, void **))(void *)GetProcAddress(c->hxps, "CreateStreamReceiverOnFileHandle");
    }

    c->hd2d = LoadLibraryA("d2d1.dll");
    c->hd3d = LoadLibraryA("d3d11.dll");
    if (c->hd2d && c->hd3d) {
        typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
        typedef HRESULT (WINAPI *d3d_cd_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
        d2d_cf_t pD2D = (d2d_cf_t)(void *)GetProcAddress(c->hd2d, "D2D1CreateFactory");
        d3d_cd_t pD3D = (d3d_cd_t)(void *)GetProcAddress(c->hd3d, "D3D11CreateDevice");
        if (pD2D && pD3D && SUCCEEDED(pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1_L, NULL, (void **)&c->d2d_fac)) && c->d2d_fac) {
            HRESULT hr = pD3D(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &c->d3d, NULL, &c->d3dctx);
            if (FAILED(hr) || !c->d3d)
                hr = pD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &c->d3d, NULL, &c->d3dctx);
            if (SUCCEEDED(hr) && c->d3d) {
                ID3D11Device_QueryInterface(c->d3d, &IID_IDXGIDevice, (void **)&c->dxgi);
                if (c->dxgi && SUCCEEDED(ID2D1Factory1_CreateDevice(c->d2d_fac, c->dxgi, &c->d2d_dev)) && c->d2d_dev)
                    ID2D1Device_CreateDeviceContext(c->d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &c->d2d_dc);
            }
        }
    }
}

static void wic_dw_fini(WicDwCtx *c) {
    REL(c->d2d_dc); REL(c->d2d_dev); REL(c->dxgi);
    REL(c->d3dctx); REL(c->d3d); REL(c->d2d_fac);
    if (c->hd2d) FreeLibrary(c->hd2d);
    if (c->hd3d) FreeLibrary(c->hd3d);
    if (c->dw_fac5 && c->dw_mem_ldr) {
        typedef HRESULT (WINAPI *reg_t)(void *, void *);
        ((reg_t)SLOT(c->dw_fac5, 14))(c->dw_fac5, c->dw_mem_ldr);
    }
    REL(c->dw_mem_ldr);
    REL(c->dw_fac5);
    if (c->hdw) FreeLibrary(c->hdw);
    REL(c->wic2);
    REL(c->wic_cf);
    if (c->wic) IWICImagingFactory_Release(c->wic);
    if (c->hwic) FreeLibrary(c->hwic);
    if (c->hxps) FreeLibrary(c->hxps);
    if (c->tmp_dir[0]) sf_rm_tree(c->tmp_dir);
}

static void wic_dwrite_stage1(sf_config_t *cfg, WicDwCtx *c) {
    const char *pool = "wic_dwrite";
    uint32_t step = 0;

    /* 1. WICGetMetadataContentSize / MatchMetadataContent / SerializeMetadataContent */
    if (c->GetMetaSize && c->MatchMeta && c->SerMeta) {
        typedef HRESULT (WINAPI *cmw_t)(void *, const GUID *, const GUID *, DWORD, void **);
        typedef HRESULT (WINAPI *setv_t)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
        void *mw = NULL;
        if (c->wic_cf && SUCCEEDED(((cmw_t)SLOT(c->wic_cf, 30))(c->wic_cf, &kFMT_ChunktEXt, NULL, 0, &mw)) && mw) {
            PROPVARIANT id, val;
            memset(&id, 0, sizeof(id)); memset(&val, 0, sizeof(val));
            id.vt = VT_LPSTR; id.pszVal = (LPSTR)"Title";
            val.vt = VT_LPSTR; val.pszVal = (LPSTR)"TESTMETA";
            ((setv_t)SLOT(mw, 9))(mw, NULL, &id, &val);
        }
        ULARGE_INTEGER msz; msz.QuadPart = 0;
        volatile HRESULT hr1 = E_FAIL, hr2 = E_FAIL;
        DWORD exc_m = 0;
        if (mw) {
            SF_TRY {
                hr1 = c->GetMetaSize(&GUID_ContainerFormatPng, (IUnknown *)mw, &msz);
            } SF_CATCH(exc_m) {
                hr1 = (HRESULT)exc_m;
            } SF_TRY_END;
        }
        IStream *ms = make_mem_stream(NULL, 0);
        if (mw && ms) {
            SF_TRY {
                hr2 = c->SerMeta(&GUID_ContainerFormatPng, (IUnknown *)mw, 0, ms);
            } SF_CATCH(exc_m) {
                hr2 = (HRESULT)exc_m;
            } SF_TRY_END;
        }
        REL(mw);
        size_t slen = 0;
        uint8_t *sbytes = ms ? stream_to_bytes(ms, &slen) : NULL;
        uint64_t sh = sbytes ? sf_hash_bytes(sbytes, slen) : 0;
        free(sbytes);
        REL(ms);
        sf_log_step(cfg, pool, 0, ++step, "wic_meta_ser", HR_NORM(hr1), 0, "sz=%llu,hr2=%lx,h=%016llx",
                    (unsigned long long)msz.QuadPart, (unsigned long)hr2, (unsigned long long)sh);

        static const BYTE app1_hdr[] = { 'E','x','i','f',0,0,'I','I',42,0,8,0,0,0 };
        static const BYTE junk_hdr[] = { 0xDE,0xAD,0xBE,0xEF,0x11,0x22,0x33,0x44 };
        GUID matched; memset(&matched, 0, sizeof(matched));
        IStream *es = make_mem_stream(app1_hdr, sizeof(app1_hdr));
        HRESULT hm1 = es ? c->MatchMeta(&GUID_ContainerFormatJpeg, NULL, es, &matched) : E_FAIL;
        int is_app1 = IsEqualGUID(&matched, &kFMT_App1);
        REL(es);
        IStream *js = make_mem_stream(junk_hdr, sizeof(junk_hdr));
        HRESULT hm2 = js ? c->MatchMeta(&GUID_ContainerFormatJpeg, NULL, js, &matched) : E_FAIL;
        REL(js);
        sf_log_step(cfg, pool, 0, ++step, "wic_meta_match", HR_NORM(hm1), 0, "app1=%d,junk=%lx", is_app1, (unsigned long)hm2);
    }

    /* 2. WIC QueryWriter edge checks & IWICPersistStream::SaveEx / SetValueByIndex */
    if (c->wic && c->wic_cf) {
        IWICMetadataQueryWriter *qw = NULL;
        HRESULT hr_badc = IWICImagingFactory_CreateQueryWriter(c->wic, &GUID_ContainerFormatPng, NULL, &qw);
        if (qw) { IWICMetadataQueryWriter_Release(qw); qw = NULL; }
        HRESULT hr_emp = E_FAIL;
        if (SUCCEEDED(IWICImagingFactory_CreateQueryWriter(c->wic, &kFMT_Ifd, NULL, &qw)) && qw) {
            PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            pv.vt = VT_LPSTR; pv.pszVal = (LPSTR)"hello";
            hr_emp = IWICMetadataQueryWriter_SetMetadataByName(qw, L"", &pv);
            IWICMetadataQueryWriter_Release(qw);
        }
        sf_log_step(cfg, pool, 0, ++step, "wic_qw_edge", HR_NORM(hr_badc), 0, "emp=%lx", (unsigned long)hr_emp);

        typedef HRESULT (WINAPI *cmw_t)(void *, const GUID *, const GUID *, DWORD, void **);
        typedef HRESULT (WINAPI *setv_t)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
        typedef HRESULT (WINAPI *setvi_t)(void *, UINT, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
        typedef HRESULT (WINAPI *ps_save_t)(void *, IStream *, DWORD, BOOL);
        typedef HRESULT (WINAPI *ps_dirty_t)(void *);

        void *tw = NULL;
        HRESULT hrt = ((cmw_t)SLOT(c->wic_cf, 30))(c->wic_cf, &kFMT_ChunktEXt, NULL, 0, &tw);
        HRESULT hrs = E_FAIL, hri = E_FAIL, hrd = E_FAIL;
        if (SUCCEEDED(hrt) && tw) {
            PROPVARIANT id, val, id2, val2;
            memset(&id, 0, sizeof(id)); memset(&val, 0, sizeof(val));
            memset(&id2, 0, sizeof(id2)); memset(&val2, 0, sizeof(val2));
            id.vt = VT_LPSTR; id.pszVal = (LPSTR)"Title";
            val.vt = VT_LPSTR; val.pszVal = (LPSTR)"V1";
            ((setv_t)SLOT(tw, 9))(tw, NULL, &id, &val);
            id2.vt = VT_LPSTR; id2.pszVal = (LPSTR)"Author";
            val2.vt = VT_LPSTR; val2.pszVal = (LPSTR)"P8S3";
            hri = ((setvi_t)SLOT(tw, 10))(tw, 0, NULL, &id2, &val2);
            void *ps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)tw, &kIID_IWICPersistStream, &ps)) && ps) {
                IStream *st = make_mem_stream(NULL, 0);
                if (st) {
                    hrs = ((ps_save_t)SLOT(ps, 9))(ps, st, 0, TRUE);
                    hrd = ((ps_dirty_t)SLOT(ps, 4))(ps);
                    IStream_Release(st);
                }
                REL(ps);
            }
            REL(tw);
        }
        void *iw = NULL;
        HRESULT hr_ifd_svi = E_FAIL;
        if (SUCCEEDED(((cmw_t)SLOT(c->wic_cf, 30))(c->wic_cf, &kFMT_Ifd, NULL, 0, &iw)) && iw) {
            PROPVARIANT id, val; memset(&id, 0, sizeof(id)); memset(&val, 0, sizeof(val));
            id.vt = VT_UI2; id.uiVal = 270; val.vt = VT_LPSTR; val.pszVal = (LPSTR)"abc";
            ((setv_t)SLOT(iw, 9))(iw, NULL, &id, &val);
            hr_ifd_svi = ((setvi_t)SLOT(iw, 10))(iw, 0, NULL, &id, &val);
            REL(iw);
        }
        sf_log_step(cfg, pool, 0, ++step, "wic_persist_svi", HR_NORM(hrs), 0, "svi=%lx,dty=%lx,ifd=%lx",
                    (unsigned long)hri, (unsigned long)hrd, (unsigned long)hr_ifd_svi);
    }

    /* 3. IDWriteFontFace4::GetGlyphImageFormats / GetGlyphImageData */
    if (c->dw_fac5 && c->dw_mem_ldr) {
        uint8_t ttf[2048];
        size_t sz = build_svg_cbdt_ttf(ttf, sizeof(ttf));
        typedef HRESULT (WINAPI *cmf_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
        typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, void **, UINT32, int, void **);
        void *ff = NULL, *face = NULL, *ff4 = NULL;
        if (sz > 0 && SUCCEEDED(((cmf_t)SLOT(c->dw_mem_ldr, 4))(c->dw_mem_ldr, c->dw_fac5, ttf, (UINT32)sz, NULL, &ff)) && ff) {
            ((cff_t)SLOT(c->dw_fac5, 9))(c->dw_fac5, 1, 1, &ff, 0, 0, &face);
            if (face) IUnknown_QueryInterface((IUnknown *)face, &kIID_IDWriteFontFace4_L, &ff4);
        }
        if (ff4) {
            typedef HRESULT (WINAPI *gf_t)(void *, uint16_t, uint32_t, uint32_t, int *);
            typedef HRESULT (WINAPI *gi_t)(void *, uint16_t, uint32_t, int, DW_GID_L *, void **);
            typedef void    (WINAPI *ri_t)(void *, void *);
            gf_t get_f = (gf_t)SLOT(ff4, 49);
            gi_t get_i = (gi_t)SLOT(ff4, 51);
            ri_t rel_i = (ri_t)SLOT(ff4, 52);
            int f1 = 0, f0 = 0xFF, finv = 0xFF;
            HRESULT hf1 = get_f(ff4, 1, 0, 0xFFFFFFFFu, &f1);
            get_f(ff4, 0, 8, 64, &f0);
            get_f(ff4, 1, 64, 8, &finv);
            sf_log_step(cfg, pool, 0, ++step, "dw_glyph_fmts", HR_NORM(hf1), 0, "f1=%x,f0=%x,inv=%x", f1, f0, finv);

            DW_GID_L d; memset(&d, 0, sizeof(d)); void *ctx = NULL;
            HRESULT hs1 = get_i(ff4, 1, 64, 0x08, &d, &ctx);
            uint64_t h1 = (SUCCEEDED(hs1) && d.imageData) ? sf_hash_bytes(d.imageData, d.imageDataSize) : 0;
            if (ctx) rel_i(ff4, ctx);

            memset(&d, 0, sizeof(d)); ctx = NULL;
            HRESULT hs2 = get_i(ff4, 2, 64, 0x08, &d, &ctx);
            uint64_t h2 = (SUCCEEDED(hs2) && d.imageData) ? sf_hash_bytes(d.imageData, d.imageDataSize) : 0;
            if (ctx) rel_i(ff4, ctx);

            memset(&d, 0, sizeof(d)); ctx = NULL;
            HRESULT hp2 = get_i(ff4, 2, 64, 0x10 /* PNG -> CBDT fallback */, &d, &ctx);
            uint32_t p2sz = SUCCEEDED(hp2) ? d.imageDataSize : 0;
            if (ctx) rel_i(ff4, ctx);

            sf_log_step(cfg, pool, 0, ++step, "dw_glyph_data", HR_NORM(hs1), 0, "h1=%016llx,hs2=%lx,h2=%016llx,p2=%lx/%u",
                        (unsigned long long)h1, (unsigned long)hs2, (unsigned long long)h2, (unsigned long)hp2, p2sz);
        }
        REL(ff4); REL(face); REL(ff);
    }

    /* 4. IDWritePaintReader (COLRv1) */
    if (c->dw_fac5 && c->dw_mem_ldr) {
        uint8_t ttf[2048];
        size_t sz = build_colrv1_ttf(ttf, sizeof(ttf));
        typedef HRESULT (WINAPI *cmf_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
        typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, void **, UINT32, int, void **);
        typedef HRESULT (WINAPI *cpr_t)(void *, int, int, void **);
        typedef HRESULT (WINAPI *sg_t)(void *, UINT32, DW_PELEM_L *, UINT32, D2D1_RECT_F *, int *);
        typedef HRESULT (WINAPI *gs_t)(void *, UINT32, UINT32, DW_GSTOP_L *);
        typedef HRESULT (WINAPI *gsc_t)(void *, UINT32, UINT32, DW_PCOL_L *);
        typedef HRESULT (WINAPI *mv_t)(void *, DW_PELEM_L *, UINT32);
        void *ff = NULL, *face = NULL, *ff7 = NULL, *pr = NULL;
        if (sz > 0 && SUCCEEDED(((cmf_t)SLOT(c->dw_mem_ldr, 4))(c->dw_mem_ldr, c->dw_fac5, ttf, (UINT32)sz, NULL, &ff)) && ff) {
            ((cff_t)SLOT(c->dw_fac5, 9))(c->dw_fac5, 1, 1, &ff, 0, 0, &face);
            if (face) IUnknown_QueryInterface((IUnknown *)face, &kIID_IDWriteFontFace7_L, &ff7);
        }
        if (ff7 && SUCCEEDED(((cpr_t)SLOT(ff7, 61))(ff7, 0x100, 2, &pr)) && pr) {
            DW_PELEM_L el; D2D1_RECT_F clip = { 0, 0, 0, 0 }; int attrs = 0;
            memset(&el, 0, sizeof(el));
            HRESULT h1 = ((sg_t)SLOT(pr, 3))(pr, 1, &el, sizeof(el), &clip, &attrs);
            DW_GSTOP_L stops[2]; memset(stops, 0, sizeof(stops));
            HRESULT hs = ((gs_t)SLOT(pr, 10))(pr, 0, 2, stops);
            HRESULT hoob = ((gs_t)SLOT(pr, 10))(pr, 1, 2, stops);
            DW_PCOL_L pcols[2]; memset(pcols, 0, sizeof(pcols));
            HRESULT hc = ((gsc_t)SLOT(pr, 11))(pr, 0, 2, pcols);
            int ok_stops = (SUCCEEDED(hs) && stops[0].color.r > 0.9f && stops[1].color.b > 0.9f &&
                            SUCCEEDED(hc) && pcols[0].paletteEntryIndex == 0 && pcols[1].paletteEntryIndex == 1);

            memset(&el, 0, sizeof(el)); attrs = 0;
            HRESULT h4 = ((sg_t)SLOT(pr, 3))(pr, 4, &el, sizeof(el), &clip, &attrs);
            DW_PELEM_L c1, c2; memset(&c1, 0, sizeof(c1)); memset(&c2, 0, sizeof(c2));
            HRESULT hm1 = ((mv_t)SLOT(pr, 7))(pr, &c1, sizeof(c1));
            HRESULT hm2 = ((mv_t)SLOT(pr, 8))(pr, &c2, sizeof(c2));
            sf_log_step(cfg, pool, 0, ++step, "dw_colrv1_pr", HR_NORM(h1), 0,
                        "st=%d,oob=%lx,g4=%lx/%d,mv=%lx/%d,%lx/%d",
                        ok_stops, (unsigned long)hoob, (unsigned long)h4, el.paintType,
                        (unsigned long)hm1, c1.paintType, (unsigned long)hm2, c2.paintType);
        } else {
            sf_log_step(cfg, pool, 0, ++step, "dw_colrv1_pr", 0, 0, "ff7=%d", ff7 != NULL);
        }
        REL(pr); REL(ff7); REL(face); REL(ff);
    }

    /* 5. DWrite TextLayout SetNumberSubstitution (ar-SA vs en-US) */
    if (c->dw_fac5) {
        typedef HRESULT (WINAPI *ctf_t)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
        typedef HRESULT (WINAPI *ctl_t)(void *, const WCHAR *, UINT32, void *, float, float, void **);
        typedef HRESULT (WINAPI *draw_t)(void *, void *, void *, float, float);
        typedef HRESULT (WINAPI *ggi_t)(void *, const UINT32 *, UINT32, UINT16 *);
        static const WCHAR sample[7] = { 0x0627, 0x0644, L' ', L'1', L'2', L'3', 0 };
        const UINT32 ascii_cp[3] = { '1', '2', '3' };
        const UINT32 arab_cp[3]  = { 0x0661, 0x0662, 0x0663 };
        const WCHAR *locs[2] = { L"ar-SA", L"en-US" };
        int res[2] = { -1, -1 };
        for (int li = 0; li < 2; li++) {
            void *fmt = NULL, *lay = NULL;
            if (SUCCEEDED(((ctf_t)SLOT(c->dw_fac5, 15))(c->dw_fac5, L"Arial", NULL, 400, 0, 5, 16.0f, locs[li], &fmt)) && fmt) {
                if (SUCCEEDED(((ctl_t)SLOT(c->dw_fac5, 18))(c->dw_fac5, sample, 6, fmt, 400.0f, 100.0f, &lay)) && lay) {
                    DigitRenderer dr = { g_dr_vtbl, 1, 0, 0, { 0, 0, 0 }, NULL };
                    ((draw_t)SLOT(lay, 58))(lay, NULL, &dr, 0.0f, 0.0f);
                    if (dr.face) {
                        UINT16 ga[3] = { 0 }, gr[3] = { 0 };
                        ggi_t pGgi = (ggi_t)SLOT(dr.face, 11);
                        if (SUCCEEDED(pGgi(dr.face, ascii_cp, 3, ga)) && SUCCEEDED(pGgi(dr.face, arab_cp, 3, gr))) {
                            if (gr[0] != 0 && gr[0] != ga[0] &&
                                dr.got[0] == gr[0] && dr.got[1] == gr[1] && dr.got[2] == gr[2])
                                res[li] = 2; /* Arabic-Indic substituted */
                            else if (ga[0] != 0 &&
                                     dr.got[0] == ga[0] && dr.got[1] == ga[1] && dr.got[2] == ga[2])
                                res[li] = 1; /* ASCII digits preserved */
                            else
                                res[li] = 0;
                        }
                        REL(dr.face);
                    }
                    REL(lay);
                }
                REL(fmt);
            }
        }
        sf_log_step(cfg, pool, 0, ++step, "dw_numsubst", 0, 0, "ar=%d,en=%d", res[0], res[1]);
    }

    /* 6. XpsOMFactory + XpsFileStream (SetSize, CopyTo, Clone, Revert) */
    {
        void *xfac = NULL;
        HRESULT hrx = CoCreateInstance(&kCLSID_XpsOMFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IXpsOMFactory, &xfac);
        HRESULT hrq1 = E_FAIL, hru = E_FAIL;
        if (SUCCEEDED(hrx) && xfac) {
            void *f1 = NULL;
            hrq1 = IUnknown_QueryInterface((IUnknown *)xfac, &kIID_IXpsOMFactory1, &f1);
            REL(f1);
            typedef HRESULT (WINAPI *cpu_t)(void *, LPCWSTR, void **);
            void *puri = NULL;
            hru = ((cpu_t)SLOT(xfac, 38))(xfac, L"/FixedDocSeq.fdseq", &puri);
            REL(puri);
            REL(xfac);
        }
        sf_log_step(cfg, pool, 0, ++step, "xps_om_factory", HR_NORM(hrx), 0, "q1=%lx,uri=%lx",
                    (unsigned long)hrq1, (unsigned long)hru);

        if (c->XpsSender && c->XpsReceiver && c->tmp_dir[0]) {
            WCHAR xpath[MAX_PATH];
            _snwprintf(xpath, MAX_PATH, L"%ls\\xps_s1.bin", c->tmp_dir);
            const ULONG tot = 70000u; /* > 64 KiB */
            uint8_t *pay = (uint8_t *)malloc(tot);
            if (pay) {
                for (ULONG i = 0; i < tot; i++) pay[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
                HANDLE hw = CreateFileW(xpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                HRESULT hr_ss = E_FAIL, hr_rev = E_FAIL, hr_ro_ss = E_FAIL, hr_cln = E_FAIL, hr_cp = E_FAIL;
                int cln_ok = 0, cp_ok = 0;
                if (hw != INVALID_HANDLE_VALUE) {
                    IStream *ws = NULL;
                    if (SUCCEEDED(c->XpsSender(hw, (void **)&ws)) && ws) {
                        ULONG wr = 0;
                        IStream_Write(ws, pay, tot, &wr);
                        ULARGE_INTEGER sz; sz.QuadPart = 40000;
                        hr_ss = IStream_SetSize(ws, sz);
                        LARGE_INTEGER z0; z0.QuadPart = 0;
                        IStream_Seek(ws, z0, STREAM_SEEK_SET, NULL);
                        IStream_Write(ws, pay, tot, &wr);
                        hr_rev = IStream_Revert(ws);
                        IStream_Release(ws);
                    }
                    CloseHandle(hw);
                }
                HANDLE hr_f = CreateFileW(xpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hr_f != INVALID_HANDLE_VALUE) {
                    IStream *rs = NULL;
                    if (SUCCEEDED(c->XpsReceiver(hr_f, (void **)&rs)) && rs) {
                        ULARGE_INTEGER sz; sz.QuadPart = 10;
                        hr_ro_ss = IStream_SetSize(rs, sz);
                        LARGE_INTEGER p10; p10.QuadPart = 10;
                        IStream_Seek(rs, p10, STREAM_SEEK_SET, NULL);
                        IStream *cl = NULL;
                        hr_cln = IStream_Clone(rs, &cl);
                        if (SUCCEEDED(hr_cln) && cl) {
                            uint8_t b1[16] = { 0 }, b2[16] = { 0 };
                            ULONG r1 = 0, r2 = 0;
                            IStream_Read(rs, b1, 16, &r1);
                            IStream_Read(cl, b2, 16, &r2);
                            cln_ok = (r1 == 16 && r2 == 16 && memcmp(b1, pay + 10, 16) == 0 && memcmp(b2, pay + 10, 16) == 0);
                            IStream_Release(cl);
                        }
                        LARGE_INTEGER z0; z0.QuadPart = 0;
                        IStream_Seek(rs, z0, STREAM_SEEK_SET, NULL);
                        IStream *dst = make_mem_stream(NULL, 0);
                        if (dst) {
                            ULARGE_INTEGER cb, cr, cw; cb.QuadPart = tot; cr.QuadPart = 0; cw.QuadPart = 0;
                            hr_cp = IStream_CopyTo(rs, dst, cb, &cr, &cw);
                            size_t dlen = 0;
                            uint8_t *db = stream_to_bytes(dst, &dlen);
                            cp_ok = (SUCCEEDED(hr_cp) && dlen == tot && db && memcmp(db, pay, tot) == 0);
                            free(db);
                            IStream_Release(dst);
                        }
                        IStream_Release(rs);
                    }
                    CloseHandle(hr_f);
                }
                DeleteFileW(xpath);
                free(pay);
                sf_log_step(cfg, pool, 0, ++step, "xps_stream", HR_NORM(hr_ss), 0,
                            "rev=%lx,ross=%lx,cln=%lx/%d,cp=%lx/%d",
                            (unsigned long)hr_rev, (unsigned long)hr_ro_ss,
                            (unsigned long)hr_cln, cln_ok, (unsigned long)hr_cp, cp_ok);
            }
        } else {
            sf_log_step(cfg, pool, 0, ++step, "xps_stream", 0, 0, "present=0");
        }
    }
}

static void wic_dwrite_stage2(sf_config_t *cfg, WicDwCtx *c) {
    const char *pool = "wic_dwrite";
    if (!c->wic) return;

    /* Prepare shared ICC + COLRv1 PaintReader */
    uint8_t icc[144];
    memset(icc, 0, sizeof(icc));
    icc[3] = 144; memcpy(icc + 36, "acsp", 4);
    for (int i = 64; i < 144; i++) icc[i] = (uint8_t)(i ^ 0x5A);

    void *colr_ff = NULL, *colr_face = NULL, *colr_ff7 = NULL;
    if (c->dw_fac5 && c->dw_mem_ldr) {
        uint8_t ttf[2048];
        size_t tsz = build_colrv1_ttf(ttf, sizeof(ttf));
        typedef HRESULT (WINAPI *cmf_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
        typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, void **, UINT32, int, void **);
        if (tsz > 0 && SUCCEEDED(((cmf_t)SLOT(c->dw_mem_ldr, 4))(c->dw_mem_ldr, c->dw_fac5, ttf, (UINT32)tsz, NULL, &colr_ff)) && colr_ff) {
            ((cff_t)SLOT(c->dw_fac5, 9))(c->dw_fac5, 1, 1, &colr_ff, 0, 0, &colr_face);
            if (colr_face) IUnknown_QueryInterface((IUnknown *)colr_face, &kIID_IDWriteFontFace7_L, &colr_ff7);
        }
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x22220002ULL);

        uint8_t *enc_blobs[2] = { NULL, NULL };
        size_t enc_lens[2] = { 0, 0 };
        void *mws[2] = { NULL, NULL };
        void *pr = NULL;
        if (colr_ff7) {
            typedef HRESULT (WINAPI *cpr_t)(void *, int, int, void **);
            ((cpr_t)SLOT(colr_ff7, 61))(colr_ff7, 0x100, 2, &pr);
        }

        for (uint32_t step = 1; step <= cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 7u;
            sf_set_ctx(cfg, pool, seed, step, "stage2");

            if (op == 0) {
                /* IWICImageEncoder real D2D1 -> WIC PNG encode + decode verify */
                uint8_t tag = (uint8_t)(sf_rng_u32(&r) & 0xFFu);
                if (c->wic2 && c->d2d_dev && c->d2d_dc) {
                    typedef HRESULT (WINAPI *cie_t)(void *, void *, void **);
                    typedef HRESULT (WINAPI *cb1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
                    void *ie = NULL;
                    HRESULT hr = ((cie_t)SLOT(c->wic2, 28))(c->wic2, c->d2d_dev, &ie);
                    uint64_t ph = 0;
                    if (SUCCEEDED(hr) && ie) {
                        typedef HRESULT (WINAPI *wf_t)(void *, void *, void *, const WIC_IEP_M *);
                        uint8_t px_in[4 * 4 * 4];
                        for (int i = 0; i < 16; i++) {
                            px_in[i * 4 + 0] = tag;
                            px_in[i * 4 + 1] = 0x44;
                            px_in[i * 4 + 2] = 0xCC;
                            px_in[i * 4 + 3] = 0xFF;
                        }
                        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
                        D2D1_SIZE_U sz4 = { 4, 4 };
                        ID2D1Bitmap1 *src = NULL;
                        if (SUCCEEDED(((cb1_t)SLOT(c->d2d_dc, 57))(c->d2d_dc, sz4, px_in, 16, &bp, &src)) && src) {
                            IStream *stm = make_mem_stream(NULL, 0);
                            IWICBitmapEncoder *enc = NULL;
                            IWICBitmapFrameEncode *fe = NULL;
                            if (stm && SUCCEEDED(IWICImagingFactory_CreateEncoder(c->wic, &GUID_ContainerFormatPng, NULL, &enc)) && enc) {
                                IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
                                if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
                                    IWICBitmapFrameEncode_Initialize(fe, NULL);
                                    WIC_IEP_M p = { { 87, 1 }, 96.f, 96.f, 0.f, 0.f, 4, 4 };
                                    hr = ((wf_t)SLOT(ie, 3))(ie, src, fe, &p);
                                    if (SUCCEEDED(hr)) {
                                        IWICBitmapFrameEncode_Commit(fe);
                                        IWICBitmapEncoder_Commit(enc);
                                        LARGE_INTEGER z0; z0.QuadPart = 0;
                                        IStream_Seek(stm, z0, STREAM_SEEK_SET, NULL);
                                        IWICBitmapDecoder *dec = NULL;
                                        if (SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(c->wic, stm, NULL, 0, &dec)) && dec) {
                                            IWICBitmapFrameDecode *df = NULL;
                                            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &df)) && df) {
                                                BYTE out_px[64] = { 0 };
                                                if (SUCCEEDED(IWICBitmapFrameDecode_CopyPixels(df, NULL, 16, 64, out_px)))
                                                    ph = sf_hash_bytes(out_px, 64);
                                                IWICBitmapFrameDecode_Release(df);
                                            }
                                            IWICBitmapDecoder_Release(dec);
                                        }
                                    }
                                    IWICBitmapFrameEncode_Release(fe);
                                }
                                IWICBitmapEncoder_Release(enc);
                            }
                            REL(stm);
                            REL(src);
                        }
                        REL(ie);
                    }
                    sf_log_step(cfg, pool, seed, step, "wic_imgenc", HR_NORM(hr), 0, "h=%016llx", (unsigned long long)ph);
                } else {
                    sf_log_step(cfg, pool, seed, step, "wic_imgenc", 0, 0, "skip=1");
                }
            } else if (op == 1) {
                /* Encode PNG/JPEG/TIFF with ICC + thumbnail (and hostile CC check) */
                static const GUID *const kFmts[3] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatJpeg, &GUID_ContainerFormatTiff };
                int fi = (int)(sf_rng_u32(&r) % 3u);
                int slot = (int)(sf_rng_u32(&r) & 1u);
                IStream *os = make_mem_stream(NULL, 0);
                IWICBitmapEncoder *enc = NULL;
                IWICBitmapFrameEncode *fe = NULL;
                IWICColorContext *cc = NULL;
                IWICBitmap *th = NULL;
                HostileCC hcc = { g_hcc_vtbl, 1 };
                BYTE px[4 * 4 * 3], tpx[2 * 2 * 3];
                memset(px, 0x70 + fi * 16, sizeof(px));
                memset(tpx, 0x50 + fi * 16, sizeof(tpx));
                IWICImagingFactory_CreateColorContext(c->wic, &cc);
                if (cc) IWICColorContext_InitializeFromMemory(cc, icc, sizeof(icc));
                IWICImagingFactory_CreateBitmapFromMemory(c->wic, 2, 2, &GUID_WICPixelFormat24bppBGR, 6, sizeof(tpx), tpx, &th);
                HRESULT hr = E_FAIL, hr_hostile = S_OK;
                if (os && SUCCEEDED(IWICImagingFactory_CreateEncoder(c->wic, kFmts[fi], NULL, &enc)) && enc) {
                    IWICBitmapEncoder_Initialize(enc, os, WICBitmapEncoderNoCache);
                    if (fi == 0 && cc) IWICBitmapEncoder_SetColorContexts(enc, 1, &cc);
                    if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
                        IWICBitmapFrameEncode_Initialize(fe, NULL);
                        IWICBitmapFrameEncode_SetSize(fe, 4, 4);
                        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
                        IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
                        if (fi != 0) {
                            IWICColorContext *hp = (IWICColorContext *)&hcc;
                            hr_hostile = IWICBitmapFrameEncode_SetColorContexts(fe, 1, &hp);
                            if (cc) IWICBitmapFrameEncode_SetColorContexts(fe, 1, &cc);
                            if (th) {
                                if (fi == 1) IWICBitmapEncoder_SetThumbnail(enc, (IWICBitmapSource *)th);
                                else IWICBitmapFrameEncode_SetThumbnail(fe, (IWICBitmapSource *)th);
                            }
                        }
                        IWICBitmapFrameEncode_WritePixels(fe, 4, 12, sizeof(px), px);
                        IWICBitmapFrameEncode_Commit(fe);
                        hr = IWICBitmapEncoder_Commit(enc);
                        IWICBitmapFrameEncode_Release(fe);
                    }
                    IWICBitmapEncoder_Release(enc);
                }
                if (SUCCEEDED(hr) && os) {
                    free(enc_blobs[slot]);
                    enc_blobs[slot] = stream_to_bytes(os, &enc_lens[slot]);
                }
                REL(th); REL(cc); REL(os);
                sf_log_step(cfg, pool, seed, step, "wic_enc_icc", HR_NORM(hr), 0, "f=%d,hcc=%lx,ok=%d",
                            fi, (unsigned long)hr_hostile, enc_lens[slot] > 16);
            } else if (op == 2) {
                /* Decode stored blob + verify ICC + thumbnail + FastMetadataEncoder */
                int slot = (int)(sf_rng_u32(&r) & 1u);
                HRESULT hr = E_FAIL, hr_fme = E_FAIL;
                int icc_ok = 0, has_th = 0;
                if (enc_blobs[slot] && enc_lens[slot] > 16) {
                    IStream *is = make_mem_stream(enc_blobs[slot], enc_lens[slot]);
                    IWICBitmapDecoder *dec = NULL;
                    if (is) hr = IWICImagingFactory_CreateDecoderFromStream(c->wic, is, NULL, 0, &dec);
                    if (SUCCEEDED(hr) && dec) {
                        IWICBitmapFrameDecode *fr = NULL;
                        if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                            IWICColorContext *co = NULL;
                            UINT cnt = 0;
                            if (SUCCEEDED(IWICImagingFactory_CreateColorContext(c->wic, &co)) && co) {
                                if (SUCCEEDED(IWICBitmapFrameDecode_GetColorContexts(fr, 1, &co, &cnt)) && cnt == 1) {
                                    BYTE got[256] = { 0 }; UINT gsz = 0;
                                    if (SUCCEEDED(IWICColorContext_GetProfileBytes(co, sizeof(got), got, &gsz)) &&
                                        gsz == sizeof(icc) && memcmp(got, icc, sizeof(icc)) == 0)
                                        icc_ok = 1;
                                }
                                IWICColorContext_Release(co);
                            }
                            IWICBitmapSource *th = NULL;
                            if (SUCCEEDED(IWICBitmapFrameDecode_GetThumbnail(fr, &th)) && th) {
                                has_th = 1;
                                IWICBitmapSource_Release(th);
                            }
                            IWICFastMetadataEncoder *fme = NULL;
                            hr_fme = IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode(c->wic, fr, &fme);
                            if (SUCCEEDED(hr_fme) && fme) {
                                hr_fme = IWICFastMetadataEncoder_Commit(fme);
                                IWICFastMetadataEncoder_Release(fme);
                            }
                            IWICBitmapFrameDecode_Release(fr);
                        }
                        IWICBitmapDecoder_Release(dec);
                    }
                    REL(is);
                }
                sf_log_step(cfg, pool, seed, step, "wic_dec_fme", HR_NORM(hr), 0, "icc=%d,th=%d,fme=%lx",
                            icc_ok, has_th, (unsigned long)hr_fme);
            } else if (op == 3) {
                /* IWICPersistStream::SaveEx + LoadEx + SetValueByIndex on tEXt / APE / IFD */
                int slot = (int)(sf_rng_u32(&r) & 1u);
                if (c->wic_cf) {
                    typedef HRESULT (WINAPI *cmw_t)(void *, const GUID *, const GUID *, DWORD, void **);
                    typedef HRESULT (WINAPI *cmr_t)(void *, const GUID *, const GUID *, DWORD, IStream *, void **);
                    typedef HRESULT (WINAPI *setv_t)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
                    typedef HRESULT (WINAPI *ps_sv_t)(void *, IStream *, DWORD, BOOL);
                    typedef HRESULT (WINAPI *ps_ld_t)(void *, IStream *, const GUID *, DWORD);
                    const GUID *fmt = (slot == 0) ? &kFMT_ChunktEXt : &kFMT_APE;
                    if (!mws[slot]) ((cmw_t)SLOT(c->wic_cf, 30))(c->wic_cf, fmt, NULL, 0, &mws[slot]);
                    HRESULT hr = E_FAIL, hr_rt = E_FAIL;
                    if (mws[slot]) {
                        PROPVARIANT k, v; memset(&k, 0, sizeof(k)); memset(&v, 0, sizeof(v));
                        k.vt = VT_LPSTR; k.pszVal = (LPSTR)(slot == 0 ? "Key" : "Application");
                        if (slot == 0) { v.vt = VT_LPSTR; v.pszVal = (LPSTR)"Val"; }
                        else { v.vt = VT_UI4; v.ulVal = 0x1234u + step; }
                        ((setv_t)SLOT(mws[slot], 9))(mws[slot], NULL, &k, &v);
                        void *ps = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mws[slot], &kIID_IWICPersistStream, &ps)) && ps) {
                            IStream *st = make_mem_stream(NULL, 0);
                            if (st) {
                                hr = ((ps_sv_t)SLOT(ps, 9))(ps, st, 0, TRUE);
                                LARGE_INTEGER z0; z0.QuadPart = 0;
                                IStream_Seek(st, z0, STREAM_SEEK_SET, NULL);
                                void *mr = NULL;
                                if (SUCCEEDED(((cmr_t)SLOT(c->wic_cf, 28))(c->wic_cf, fmt, NULL, 0, NULL, &mr)) && mr) {
                                    void *rps = NULL;
                                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mr, &kIID_IWICPersistStream, &rps)) && rps) {
                                        hr_rt = ((ps_ld_t)SLOT(rps, 8))(rps, st, NULL, 0);
                                        REL(rps);
                                    }
                                    REL(mr);
                                }
                                IStream_Release(st);
                            }
                            REL(ps);
                        }
                    }
                    sf_log_step(cfg, pool, seed, step, "wic_saveex_rt", HR_NORM(hr), 0, "s=%d,rt=%lx", slot, (unsigned long)hr_rt);
                } else {
                    sf_log_step(cfg, pool, seed, step, "wic_saveex_rt", 0, 0, "skip=1");
                }
            } else if (op == 4) {
                /* IDWritePaintReader glyph cycling + gradient stops */
                UINT32 gid = sf_rng_u32(&r) % 5u;
                UINT32 f0 = sf_rng_u32(&r) % 2u;
                if (pr) {
                    typedef HRESULT (WINAPI *sg_t)(void *, UINT32, DW_PELEM_L *, UINT32, D2D1_RECT_F *, int *);
                    typedef HRESULT (WINAPI *gs_t)(void *, UINT32, UINT32, DW_GSTOP_L *);
                    DW_PELEM_L el; memset(&el, 0, sizeof(el));
                    D2D1_RECT_F clip = { 0, 0, 0, 0 }; int attrs = 0;
                    HRESULT hr = ((sg_t)SLOT(pr, 3))(pr, gid, &el, sizeof(el), &clip, &attrs);
                    HRESULT hs = S_OK;
                    if (SUCCEEDED(hr) && (el.paintType == 4 || el.paintType == 5 || el.paintType == 6)) {
                        DW_GSTOP_L stp[2]; memset(stp, 0, sizeof(stp));
                        hs = ((gs_t)SLOT(pr, 10))(pr, f0, 1, stp);
                    }
                    sf_log_step(cfg, pool, seed, step, "dw_pr_cycle", HR_NORM(hr), 0, "g=%u,ty=%d,hs=%lx",
                                gid, el.paintType, (unsigned long)hs);
                } else {
                    sf_log_step(cfg, pool, seed, step, "dw_pr_cycle", 0, 0, "skip=1");
                }
            } else if (op == 5) {
                UINT64 new_sz = 16u + (sf_rng_u32(&r) % 64u);
                if (c->XpsSender && c->tmp_dir[0]) {
                    WCHAR p[MAX_PATH];
                    _snwprintf(p, MAX_PATH, L"%ls\\xs_%llu.bin", c->tmp_dir, (unsigned long long)(seed & 7u));
                    HANDLE hf = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    HRESULT hr = E_FAIL;
                    if (hf != INVALID_HANDLE_VALUE) {
                        IStream *s = NULL;
                        if (SUCCEEDED(c->XpsSender(hf, (void **)&s)) && s) {
                            uint8_t d[64];
                            memset(d, (int)(step & 0xFFu), sizeof(d));
                            ULONG wr = 0;
                            IStream_Write(s, d, sizeof(d), &wr);
                            ULARGE_INTEGER ns; ns.QuadPart = new_sz;
                            hr = IStream_SetSize(s, ns);
                            IStream_Revert(s);
                            IStream_Release(s);
                        }
                        CloseHandle(hf);
                        DeleteFileW(p);
                    }
                    sf_log_step(cfg, pool, seed, step, "xps_stream_op", HR_NORM(hr), 0, "");
                } else {
                    sf_log_step(cfg, pool, seed, step, "xps_stream_op", 0, 0, "skip=1");
                }
            } else {
                /* Release/recycle metadata writer slot */
                int slot = (int)(sf_rng_u32(&r) & 1u);
                int had = (mws[slot] != NULL);
                REL(mws[slot]);
                sf_log_step(cfg, pool, seed, step, "wic_mw_rel", had, 0, "s=%d", slot);
            }
        }

        REL(pr);
        REL(mws[0]); REL(mws[1]);
        free(enc_blobs[0]); free(enc_blobs[1]);
    }

    REL(colr_ff7); REL(colr_face); REL(colr_ff);
}

typedef struct {
    IWICImagingFactory *wic;
    void *dw_fac5;
    void *dw_mem_ldr;
    const uint8_t *colr_ttf;
    size_t colr_sz;
    DWORD start_tick;
} WicDwMtArg;

static DWORD WINAPI wic_dw_mt_worker(LPVOID arg) {
    WicDwMtArg *a = (WicDwMtArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    uint8_t tiff[300];
    size_t tlen = build_tiff_1bpp_tiled(tiff, sizeof(tiff));
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - a->start_tick) < 100u && iter < 250) {
        iter++;
        if (a->wic && tlen > 0) {
            IStream *s = make_mem_stream(tiff, tlen);
            IWICBitmapDecoder *dec = NULL;
            if (s && SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(a->wic, s, NULL, 0, &dec)) && dec) {
                IWICBitmapFrameDecode *fr = NULL;
                if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                    UINT w = 0, h = 0;
                    IWICBitmapFrameDecode_GetSize(fr, &w, &h);
                    IWICBitmapFrameDecode_Release(fr);
                }
                IWICBitmapDecoder_Release(dec);
            }
            REL(s);
        }
        if (a->dw_fac5 && a->dw_mem_ldr && a->colr_sz > 0 && (iter & 3u) == 0) {
            typedef HRESULT (WINAPI *cmf_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
            typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, void **, UINT32, int, void **);
            void *ff = NULL, *face = NULL;
            if (SUCCEEDED(((cmf_t)SLOT(a->dw_mem_ldr, 4))(a->dw_mem_ldr, a->dw_fac5, a->colr_ttf, (UINT32)a->colr_sz, NULL, &ff)) && ff) {
                ((cff_t)SLOT(a->dw_fac5, 9))(a->dw_fac5, 1, 1, &ff, 0, 0, &face);
                REL(face); REL(ff);
            }
        }
    }
    CoUninitialize();
    return 0;
}

static void wic_dwrite_stage3(sf_config_t *cfg, WicDwCtx *c) {
    const char *pool = "wic_dwrite";
    uint8_t t1[300], t4[300], tpb[160], tlzw[160], icc_base[368], colr_base[1024], svg_base[1536];
    size_t l_t1   = build_tiff_1bpp_tiled(t1, sizeof(t1));
    size_t l_t4   = build_tiff_4bpp_tiled(t4, sizeof(t4));
    size_t l_tpb  = build_tiff_packbits(tpb, sizeof(tpb));
    size_t l_tlzw = build_tiff_lzw(tlzw, sizeof(tlzw));
    size_t l_icc  = build_rb_swap_icc(icc_base, sizeof(icc_base));
    size_t l_colr = build_colrv1_ttf(colr_base, sizeof(colr_base));
    size_t l_svg  = build_svg_cbdt_ttf(svg_base, sizeof(svg_base));

    /* Fixed static valid 2x2 RGB PNG wrapped in BMP BI_PNG header (identical bytes on Win11 & Titania) */
    static const uint8_t kStaticPng2x2[73] = {
        0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,
        0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x02,0x00,0x00,0x00,0xfd,0xd4,0x9a,
        0x73,0x00,0x00,0x00,0x10,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x78,0xd0,0x20,0x00,
        0x44,0x0c,0x10,0x0a,0x00,0x2b,0x8e,0x05,0xc1,0x3c,0x27,0x9f,0x3e,0x00,0x00,0x00,
        0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82
    };
    uint8_t bmp_png[54 + sizeof(kStaticPng2x2)];
    size_t l_bmppng = sizeof(bmp_png);
    memset(bmp_png, 0, 54);
    bmp_png[0] = 'B'; bmp_png[1] = 'M';
    wr32_le(bmp_png + 2, (uint32_t)l_bmppng);
    wr32_le(bmp_png + 10, 54);
    wr32_le(bmp_png + 14, 40);
    wr32_le(bmp_png + 18, 2); wr32_le(bmp_png + 22, 2);
    wr16_le(bmp_png + 26, 1); wr32_le(bmp_png + 30, 5 /* BI_PNG */);
    wr32_le(bmp_png + 34, (uint32_t)sizeof(kStaticPng2x2));
    memcpy(bmp_png + 54, kStaticPng2x2, sizeof(kStaticPng2x2));

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A020002ULL);

        /* 1. Mutated TIFF (cycles across 1bpp tiled, 4bpp tiled, PackBits, LZW) */
        if (c->wic) {
            const uint8_t *srcs[4] = { t1, t4, tpb, tlzw };
            const size_t   lens[4] = { l_t1, l_t4, l_tpb, l_tlzw };
            int idx = (int)(si & 3u);
            uint8_t buf[384];
            memcpy(buf, srcs[idx], lens[idx]);
            size_t mlen = sf_mutate_blob(&r, buf, lens[idx], sizeof(buf));
            IStream *s = make_mem_stream(buf, mlen);
            IWICBitmapDecoder *dec = NULL;
            HRESULT hr = s ? IWICImagingFactory_CreateDecoderFromStream(c->wic, s, NULL, 0, &dec) : E_FAIL;
            UINT w = 0, h = 0;
            if (SUCCEEDED(hr) && dec) {
                IWICBitmapFrameDecode *fr = NULL;
                if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                    IWICBitmapFrameDecode_GetSize(fr, &w, &h);
                    if (w > 0 && w <= 64 && h > 0 && h <= 64) {
                        BYTE px[64 * 64 * 4];
                        (void)IWICBitmapFrameDecode_CopyPixels(fr, NULL, w * 4, sizeof(px), px);
                    }
                    IWICBitmapFrameDecode_Release(fr);
                }
                IWICBitmapDecoder_Release(dec);
            }
            REL(s);
            sf_log_step(cfg, pool, seed, 3001u, "mut_tiff", SUCCEEDED(hr) ? 1 : 0, 0, "t=%d,w=%u,h=%u", idx, w, h);
        }

        /* 2. Mutated BMP BI_PNG */
        if (c->wic && l_bmppng > 0) {
            uint8_t buf[512];
            memcpy(buf, bmp_png, l_bmppng);
            size_t mlen = sf_mutate_blob(&r, buf, l_bmppng, sizeof(buf));
            IStream *s = make_mem_stream(buf, mlen);
            IWICBitmapDecoder *dec = NULL;
            HRESULT hr = s ? IWICImagingFactory_CreateDecoderFromStream(c->wic, s, NULL, 0, &dec) : E_FAIL;
            if (dec) IWICBitmapDecoder_Release(dec);
            REL(s);
            sf_log_step(cfg, pool, seed, 3002u, "mut_bmp_png", SUCCEEDED(hr) ? 1 : 0, 0, "");
        }

        /* 3. Mutated ICC profile */
        if (c->wic && l_icc > 0) {
            uint8_t buf[448];
            memcpy(buf, icc_base, l_icc);
            size_t mlen = sf_mutate_blob(&r, buf, l_icc, sizeof(buf));
            IWICColorContext *cc = NULL;
            HRESULT hr = E_FAIL;
            if (SUCCEEDED(IWICImagingFactory_CreateColorContext(c->wic, &cc)) && cc) {
                hr = IWICColorContext_InitializeFromMemory(cc, buf, (UINT)mlen);
                IWICColorContext_Release(cc);
            }
            sf_log_step(cfg, pool, seed, 3003u, "mut_icc", HR_NORM(hr), 0, "");
        }

        /* 4. Mutated COLRv1 / SVG-CBDT font table */
        if (c->dw_fac5 && c->dw_mem_ldr) {
            int use_svg = (int)(si & 1u);
            uint8_t buf[1600];
            size_t blen = use_svg ? l_svg : l_colr;
            memcpy(buf, use_svg ? svg_base : colr_base, blen);
            size_t mlen = sf_mutate_blob(&r, buf, blen, sizeof(buf));
            typedef HRESULT (WINAPI *cmf_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
            typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, void **, UINT32, int, void **);
            void *ff = NULL, *face = NULL;
            HRESULT hr = ((cmf_t)SLOT(c->dw_mem_ldr, 4))(c->dw_mem_ldr, c->dw_fac5, buf, (UINT32)mlen, NULL, &ff);
            if (SUCCEEDED(hr) && ff) {
                hr = ((cff_t)SLOT(c->dw_fac5, 9))(c->dw_fac5, 1, 1, &ff, 0, 0, &face);
                if (SUCCEEDED(hr) && face) {
                    if (use_svg) {
                        void *ff4 = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)face, &kIID_IDWriteFontFace4_L, &ff4)) && ff4) {
                            typedef HRESULT (WINAPI *gf_t)(void *, uint16_t, uint32_t, uint32_t, int *);
                            typedef HRESULT (WINAPI *gi_t)(void *, uint16_t, uint32_t, int, DW_GID_L *, void **);
                            typedef void    (WINAPI *ri_t)(void *, void *);
                            int fm = 0;
                            ((gf_t)SLOT(ff4, 49))(ff4, 1, 0, 0xFFFFFFFFu, &fm);
                            DW_GID_L gd; memset(&gd, 0, sizeof(gd)); void *ctx = NULL;
                            if (SUCCEEDED(((gi_t)SLOT(ff4, 51))(ff4, 1, 64, 0x08, &gd, &ctx)) && ctx)
                                ((ri_t)SLOT(ff4, 52))(ff4, ctx);
                            REL(ff4);
                        }
                    } else {
                        void *ff7 = NULL, *pr = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)face, &kIID_IDWriteFontFace7_L, &ff7)) && ff7) {
                            typedef HRESULT (WINAPI *cpr_t)(void *, int, int, void **);
                            typedef HRESULT (WINAPI *sg_t)(void *, UINT32, DW_PELEM_L *, UINT32, D2D1_RECT_F *, int *);
                            if (SUCCEEDED(((cpr_t)SLOT(ff7, 61))(ff7, 0x100, 2, &pr)) && pr) {
                                DW_PELEM_L el; memset(&el, 0, sizeof(el));
                                D2D1_RECT_F cl = { 0, 0, 0, 0 }; int at = 0;
                                ((sg_t)SLOT(pr, 3))(pr, 1, &el, sizeof(el), &cl, &at);
                                REL(pr);
                            }
                            REL(ff7);
                        }
                    }
                }
            }
            REL(face); REL(ff);
            sf_log_step(cfg, pool, seed, 3004u, "mut_font_tbl", SUCCEEDED(hr) ? 1 : 0, 0, "svg=%d", use_svg);
        }
    }

    /* Stage 3B: 100ms MT stress */
    WicDwMtArg mt = { c->wic, c->dw_fac5, c->dw_mem_ldr, colr_base, l_colr, GetTickCount() };
    HANDLE ths[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, wic_dw_mt_worker, &mt, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    sf_log_step(cfg, pool, 0, 9999u, "mt_stress", 0, 0, "ok=1");
}

static void run_pool_wic_dwrite(sf_config_t *cfg) {
    WicDwCtx ctx;
    wic_dw_init(&ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_1)) wic_dwrite_stage1(cfg, &ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_2)) wic_dwrite_stage2(cfg, &ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_3)) wic_dwrite_stage3(cfg, &ctx);
    wic_dw_fini(&ctx);
}

/* ============================================================================
 * POOL 3: d2d_dml
 * Covers: d2d1.cpp, d2d1_target.cpp, d2d1_effect.cpp, d2d1_effect_render.cpp,
 *         d2d1_list.cpp, d2d1_ink.cpp, d2d1_svg.cpp, directml.cpp,
 *         d3dcompiler_link.cpp, dcomp.cpp, d3dkmt.cpp, d3drm.cpp
 * ============================================================================ */

static const GUID kIID_ID2D1DeviceContext2  = { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } };
static const GUID kIID_ID2D1DeviceContext5  = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID kIID_ID2D1DeviceContext6  = { 0x985f7e37, 0x4ed0, 0x4a19, { 0x98, 0xa3, 0x15, 0xb0, 0xed, 0xfd, 0xe3, 0x06 } };
static const GUID kIID_ID2D1EffectImpl_L    = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };

static const GUID kFX_Flood           = { 0x61c23c20, 0xae69, 0x4d8e, { 0x94, 0xcf, 0x50, 0x07, 0x8d, 0xf6, 0x38, 0xf2 } };
static const GUID kFX_ColorManagement = { 0x1a28524c, 0xfdd6, 0x4aa4, { 0xae, 0x8f, 0x83, 0x7e, 0xb8, 0x26, 0x7b, 0x37 } };
static const GUID kFX_BitmapSource    = { 0x5fb6c24d, 0xc6dd, 0x4231, { 0x94, 0x04, 0x50, 0xf4, 0xd5, 0xc3, 0x25, 0x2d } };
static const GUID kFX_DpiComp         = { 0x6c26c5c7, 0x34e0, 0x46fc, { 0x9c, 0xfd, 0xe5, 0x82, 0x37, 0x06, 0xe2, 0x28 } };
static const GUID kFX_TableTransfer   = { 0x5bf818c3, 0x5e43, 0x48cb, { 0xb6, 0x31, 0x86, 0x83, 0x96, 0xd6, 0xa1, 0xd4 } };
static const GUID kFX_DiscreteTrans   = { 0x90866fcd, 0x488e, 0x454b, { 0xaf, 0x06, 0xe5, 0x04, 0x1b, 0x66, 0xc3, 0x6c } };
static const GUID kFX_ConvolveMatrix  = { 0x407f8c08, 0x5533, 0x4331, { 0xa3, 0x41, 0x23, 0xcc, 0x38, 0x77, 0x84, 0x3e } };
static const GUID kFX_DisplaceMap     = { 0xedc48364, 0x0417, 0x4111, { 0x94, 0x50, 0x43, 0x84, 0x5f, 0xa9, 0xf8, 0x90 } };
static const GUID kFX_Turbulence      = { 0xcf2bb6ae, 0x889a, 0x4ad7, { 0xba, 0x29, 0xa2, 0xfd, 0x73, 0x2c, 0x9f, 0xc9 } };
static const GUID kFX_Contrast        = { 0xb648a78a, 0x0ed5, 0x4f80, { 0xa9, 0x4a, 0x8e, 0x82, 0x5a, 0xca, 0x6b, 0x77 } };
static const GUID kFX_Sepia           = { 0x3a1af410, 0x5f1d, 0x4dbe, { 0x84, 0xdf, 0x91, 0x5d, 0xa7, 0x9b, 0x71, 0x53 } };
static const GUID kFX_Sharpen         = { 0xc9b887cb, 0xc5ff, 0x4dc5, { 0x97, 0x79, 0x27, 0x3d, 0xcf, 0x41, 0x7c, 0x7d } };
static const GUID kFX_Exposure        = { 0xb56c8cfa, 0xf634, 0x41ee, { 0xbe, 0xe0, 0xff, 0xa6, 0x17, 0x10, 0x60, 0x04 } };
static const GUID kFX_TempTint        = { 0x89176087, 0x8af9, 0x4a08, { 0xae, 0xb1, 0x89, 0x5f, 0x38, 0xdb, 0x17, 0x66 } };
static const GUID kFX_ChromaKey       = { 0x74c01f5b, 0x2a0d, 0x408c, { 0x88, 0xe2, 0xc7, 0xa3, 0xc7, 0x19, 0x77, 0x42 } };
static const GUID kFX_LookupTable3D   = { 0x349e0eda, 0x0088, 0x4a79, { 0x9c, 0xa3, 0xc7, 0xe3, 0x00, 0x20, 0x20, 0x20 } };
static const GUID kFX_WhiteLevel      = { 0x44a1cadb, 0x6cdd, 0x4818, { 0x8f, 0xf4, 0x26, 0xc1, 0xcf, 0xe9, 0x5b, 0xdb } };
static const GUID kFX_HdrToneMap      = { 0x7b0b748d, 0x4610, 0x4486, { 0xa9, 0x0c, 0x99, 0x9d, 0x9a, 0x2e, 0x2b, 0x11 } };
static const GUID kFX_CrossFade       = { 0x12f575e8, 0x4db1, 0x485f, { 0x9a, 0x84, 0x03, 0xa0, 0x7d, 0xd3, 0x82, 0x9f } };
static const GUID kFX_EdgeDetect      = { 0xeff583ca, 0xcb07, 0x4aa9, { 0xac, 0x5d, 0x2c, 0xc4, 0x4c, 0x76, 0x46, 0x0f } };
static const GUID kFX_Emboss          = { 0xb1c5eb2b, 0x0348, 0x43f0, { 0x81, 0x07, 0x49, 0x57, 0xca, 0xcb, 0xa2, 0xae } };
static const GUID kFX_Posterize       = { 0x2188945e, 0x33a3, 0x4366, { 0xb7, 0xbc, 0x08, 0x6b, 0xd0, 0x2d, 0x08, 0x84 } };
static const GUID kFX_Vignette        = { 0xc00c40be, 0x5e67, 0x4ca3, { 0x95, 0xb4, 0xf4, 0xb0, 0x2c, 0x11, 0x51, 0x35 } };

static const GUID *const kNew21FX[21] = {
    &kFX_BitmapSource, &kFX_DpiComp, &kFX_TableTransfer, &kFX_DiscreteTrans,
    &kFX_ConvolveMatrix, &kFX_DisplaceMap, &kFX_Turbulence, &kFX_Contrast,
    &kFX_Sepia, &kFX_Sharpen, &kFX_Exposure, &kFX_TempTint,
    &kFX_ChromaKey, &kFX_LookupTable3D, &kFX_WhiteLevel, &kFX_HdrToneMap,
    &kFX_CrossFade, &kFX_EdgeDetect, &kFX_Emboss, &kFX_Posterize, &kFX_Vignette
};

#define DC_BASE_S ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    S_DC_CREATE_BMP1 = 57, S_DC_CREATE_CC = 59, S_DC_CREATE_CC_WIC = 61,
    S_DC_CREATE_EFFECT = 63, S_DC_SET_TARGET = 74, S_DC_DRAW_IMAGE = 83,
    S_DC2_CREATE_INK = DC_BASE_S + 3, S_DC2_CREATE_INK_STYLE = DC_BASE_S + 4,
    S_DC2_CREATE_GM = DC_BASE_S + 5, S_DC2_CREATE_IMGSRC_WIC = DC_BASE_S + 6,
    S_DC2_CREATE_LUT3D = DC_BASE_S + 7,
    S_DC2_DRAW_INK = DC_BASE_S + 10, S_DC2_DRAW_GM = DC_BASE_S + 11, S_DC2_DRAW_MF1 = DC_BASE_S + 12,
    S_DC3_CREATE_SB = DC_BASE_S + 14, S_DC3_DRAW_SB = DC_BASE_S + 15,
    S_DC5_CREATE_SVG = DC_BASE_S + 23, S_DC5_DRAW_SVG = DC_BASE_S + 24,
    S_DC6_BLEND_IMG = DC_BASE_S + 27,
    S_FX_SET_VAL = 9, S_FX_SET_IN = 14, S_FX_GET_OUT = 18
};

typedef struct { float x, y, radius; } D2D1_INK_PT_L;
typedef struct { D2D1_INK_PT_L p1, p2, p3; } D2D1_INK_SEG_L;
typedef struct { UINT32 nibShape; D2D1_MATRIX_3X2_F nibTransform; } D2D1_INK_STYLE_L;

/* Custom D2D1 EffectImpl for RegisterEffectFromStream */
static float g_p8_ectx_dx = 0.0f, g_p8_ectx_dy = 0.0f;
static HRESULT g_p8_tn_hr = E_FAIL;
typedef struct { const void *vtbl; LONG refs; } CustomFxImpl;
static HRESULT WINAPI cfx_qi(void *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID2D1EffectImpl_L)) {
        InterlockedIncrement(&((CustomFxImpl *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cfx_ar(void *s) { return (ULONG)InterlockedIncrement(&((CustomFxImpl *)s)->refs); }
static ULONG WINAPI cfx_rel(void *s) { ULONG r = (ULONG)InterlockedDecrement(&((CustomFxImpl *)s)->refs); if (!r) free(s); return r; }
static HRESULT WINAPI cfx_init(void *s, void *ectx, void *graph) {
    (void)s;
    ((void (WINAPI *)(void *, float *, float *))SLOT(ectx, 3))(ectx, &g_p8_ectx_dx, &g_p8_ectx_dy);
    void *sub = NULL;
    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(ectx, 4))(ectx, &kFX_Flood, &sub)) && sub) {
        void *tn = NULL;
        g_p8_tn_hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(ectx, 6))(ectx, sub, &tn);
        if (SUCCEEDED(g_p8_tn_hr) && tn) {
            ((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 4))(graph, tn);
            REL(tn);
        }
        REL(sub);
    }
    return S_OK;
}
static HRESULT WINAPI cfx_prep(void *s, UINT32 ct) { (void)s; (void)ct; return S_OK; }
static HRESULT WINAPI cfx_setg(void *s, void *g) { (void)s; (void)g; return S_OK; }
static const void *const g_cfx_vtbl[6] = { (void *)cfx_qi, (void *)cfx_ar, (void *)cfx_rel, (void *)cfx_init, (void *)cfx_prep, (void *)cfx_setg };
static HRESULT WINAPI custom_fx_factory(IUnknown **out) {
    CustomFxImpl *m = (CustomFxImpl *)calloc(1, sizeof(*m));
    if (!m) return E_OUTOFMEMORY;
    m->vtbl = g_cfx_vtbl; m->refs = 1; *out = (IUnknown *)m; return S_OK;
}

/* DirectML minimal structs & mocks */
static const GUID kIID_ID3D12Device_L  = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_IDMLDevice1_L   = { 0xa0884f9a, 0xd2be, 0x4355, { 0xaa, 0x5d, 0x59, 0x01, 0x28, 0x1a, 0xd1, 0xd2 } };
static const GUID kIID_IDMLOperator_L  = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID kIID_IDMLCompiled_L  = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4 } };
static const GUID kIID_IDMLCmdRec_L    = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53 } };
static const GUID kIID_IDMLBindTable_L = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };

typedef struct { uint32_t DataType, Flags, DimensionCount; const uint32_t *Sizes, *Strides; uint64_t TotalTensorSizeInBytes; uint32_t GuaranteedBaseOffsetAlignment; } DML_BT_L;
typedef struct { uint32_t Type; const void *Desc; } DML_TD_L;
typedef struct { uint32_t Type; const void *Desc; } DML_OD_L;
typedef struct { const DML_TD_L *A, *B, *O; } DML_ADD_D;
typedef struct { const DML_TD_L *I, *O; } DML_RELU_D;
typedef struct { uint32_t Type; const void *Desc; } DML_GN_L;
typedef struct { uint32_t Type; const void *Desc; } DML_GE_L;
typedef struct { void *Operator; const char *Name; } DML_ON_L;
typedef struct { uintptr_t DataSize; const void *Data; const char *Name; } DML_CN_L;
typedef struct { uint32_t GraphInputIndex, ToNodeIndex, ToNodeInputIndex; const char *Name; } DML_IE_L;
typedef struct { uint32_t FromNodeIndex, FromNodeOutputIndex, GraphOutputIndex; const char *Name; } DML_OE_L;
typedef struct { uint32_t FromNodeIndex, FromNodeOutputIndex, ToNodeIndex, ToNodeInputIndex; const char *Name; } DML_ME_L;
typedef struct {
    uint32_t InputCount, OutputCount, NodeCount; const DML_GN_L *Nodes;
    uint32_t InputEdgeCount; const DML_GE_L *InputEdges;
    uint32_t OutputEdgeCount; const DML_GE_L *OutputEdges;
    uint32_t IntermediateEdgeCount; const DML_GE_L *IntermediateEdges;
} DML_GRAPH_D;
typedef struct { uint32_t RequiredDescriptorCount; uint64_t TempSz, PersSz; } DML_BP_L;
typedef struct { void *Disp; uintptr_t Cpu; uint64_t Gpu; uint32_t SizeInDescs; } DML_BTD_L;
typedef struct { void *Buffer; uint64_t Offset, SizeInBytes; } DML_BB_L;
typedef struct { uint32_t Type; const void *Desc; } DML_BD_L;

typedef struct { const void *vtbl; LONG refs; } MockD3D12L;
static HRESULT WINAPI md12_qi(void *s, const GUID *iid, void **o) {
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID3D12Device_L)) {
        InterlockedIncrement(&((MockD3D12L *)s)->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md12_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12L *)s)->refs); }
static ULONG WINAPI md12_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D12L *)s)->refs); }
static const void *const g_md12_vtbl[3] = { (void *)md12_qi, (void *)md12_ar, (void *)md12_rel };

typedef struct { const void *vtbl; LONG refs; uint8_t *buf; size_t sz; } MockD3DBufM;
static HRESULT WINAPI mbf_qi(void *s, const GUID *iid, void **o) {
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&((MockD3DBufM *)s)->refs); *o = s; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mbf_map(void *s, uint32_t sub, const void *rng, void **pp) { (void)sub; (void)rng; if (!pp) return E_POINTER; *pp = ((MockD3DBufM *)s)->buf; return S_OK; }
static void    WINAPI mbf_unmap(void *s, uint32_t sub, const void *rng) { (void)s; (void)sub; (void)rng; }
static HRESULT WINAPI mbf_stub(void *s) { (void)s; return E_NOTIMPL; }
static const void *const g_mbf_vtbl[10] = {
    (void *)mbf_qi, (void *)md12_ar, (void *)md12_rel,
    (void *)mbf_stub, (void *)mbf_stub, (void *)mbf_stub, (void *)mbf_stub, (void *)mbf_stub,
    (void *)mbf_map, (void *)mbf_unmap
};

/* D3DKMT structs */
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_AI_L;
typedef struct { ULONG NumAdapters; KMT_AI_L *pAdapters; } KMT_EA2_L;
typedef struct { union { UINT hAdapter; void *pAdapter; } u; UINT Flags; UINT hDevice; void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz; } KMT_CD_L;
typedef struct { UINT hDevice; UINT NodeOrdinal; UINT EngineAffinity; UINT Flags; void *pPriv; UINT PrivSz; UINT ClientHint; UINT hContext; void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz; UINT64 CmdOff; } KMT_CC_L;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QAI_L;
typedef struct { UINT Width, Height, Format, IntegerRefreshRate, RefreshRateNum, RefreshRateDen, ScanLineOrdering, DisplayOrientation, DisplayFixedOutput, Flags; } KMT_DM_L;
typedef struct { UINT hAdapter; UINT VidPnSourceId; KMT_DM_L *pModeList; UINT ModeCount; } KMT_GML_L;
typedef struct { UINT VidPnSourceId; KMT_DM_L DisplayMode; } KMT_CDM_L;
typedef struct { UINT Type; UINT Flags; union { struct { UINT64 InitialFenceValue; void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MF; UINT64 Res[8]; } u; UINT SharedHandle; } KMT_SI2_L;
typedef struct { UINT hDevice; KMT_SI2_L Info; UINT hSyncObject; } KMT_CS2_L;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; UINT BroadcastContextCount; UINT BroadcastContext[64]; union { UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Res[8]; } u; } KMT_SIG2_L;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; union { struct { UINT64 FenceValue; } Fence; UINT64 Res[8]; } u; } KMT_W2_L;

/* D3D11Linker minimal interfaces */
typedef struct { const char *Name, *Definition; } D3D_MACRO_L;
typedef struct {
    const char *Name, *SemanticName; UINT Type, Class, Rows, Columns, Interp, Flags;
    UINT FirstInReg, FirstInComp, FirstOutReg, FirstOutComp;
} D3D_PDESC_L;
typedef struct {
    UINT Version; const char *Creator; UINT Flags, ConstantBuffers, BoundResources;
    UINT InputParameters, OutputParameters, InstructionCount, TempRegisterCount;
    UINT pad[32];
} D3D_SDESC_L;
static const GUID kIID_ID3D11ShaderRefl = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

static size_t make_dxbc_raw(uint8_t *out, DWORD nchunks, const DWORD *tags,
                            const uint8_t *const *datas, const DWORD *sizes) {
    DWORD off = 32u + 4u * nchunks;
    memset(out, 0, 32);
    memcpy(out, "DXBC", 4);
    wr32_le(out + 20, 1);
    wr32_le(out + 28, nchunks);
    for (DWORD i = 0; i < nchunks; i++) {
        wr32_le(out + 32 + 4 * i, off);
        wr32_le(out + off, tags[i]);
        wr32_le(out + off + 4, sizes[i]);
        memcpy(out + off + 8, datas[i], sizes[i]);
        off += 8u + sizes[i];
    }
    wr32_le(out + 24, off);
    return (size_t)off;
}

static size_t build_dxbc_movc_lib(uint8_t *lib_dxbc) {
    uint8_t lfs0[16 + 2 * 48 + 32];
    memset(lfs0, 0, sizeof(lfs0));
    wr32_le(lfs0 + 0, 1); wr32_le(lfs0 + 4, 16); wr32_le(lfs0 + 8, 16 + 96); wr32_le(lfs0 + 12, 0x50u);
    uint8_t *retp = lfs0 + 16;
    wr32_le(retp + 0, 16 + 96 + 16); wr32_le(retp + 4, 16 + 96 + 24);
    wr32_le(retp + 8, 3); wr32_le(retp + 12, 1); wr32_le(retp + 16, 1); wr32_le(retp + 20, 4);
    wr32_le(retp + 28, 2); wr32_le(retp + 32, 0xFFFFFFFFu); wr32_le(retp + 40, 0);
    uint8_t *in0 = lfs0 + 16 + 48;
    wr32_le(in0 + 0, 16 + 96 + 16); wr32_le(in0 + 4, 16 + 96 + 24);
    wr32_le(in0 + 8, 3); wr32_le(in0 + 12, 1); wr32_le(in0 + 16, 1); wr32_le(in0 + 20, 4);
    wr32_le(in0 + 28, 1); wr32_le(in0 + 32, 0); wr32_le(in0 + 40, 0xFFFFFFFFu);
    strcpy((char *)lfs0 + 16 + 96, "MovcNegZero");
    strcpy((char *)lfs0 + 16 + 96 + 16, "c");

    DWORD shex_dw[21] = {
        0x50u, 21u, 0x12000037u, 0x001020F2u, 0u,
        0x00004002u, 0x80000000u, 0x80000000u, 0x80000000u, 0x80000000u,
        0x00004002u, 0x3F800000u, 0x40000000u, 0x40400000u, 0x40800000u,
        0x00004002u, 0x41100000u, 0x41100000u, 0x41100000u, 0x41100000u,
        0x0100003Eu
    };
    uint8_t inner[512], libh[32];
    DWORD itags[2] = { 0x3053464Cu, 0x58454853u };
    const uint8_t *idatas[2] = { lfs0, (const uint8_t *)shex_dw };
    DWORD isizes[2] = { sizeof(lfs0), sizeof(shex_dw) };
    size_t ilen = make_dxbc_raw(inner, 2, itags, idatas, isizes);
    memset(libh, 0, sizeof(libh)); wr32_le(libh + 0, 8); strcpy((char *)libh + 8, "MovcLib");
    DWORD otags[2] = { 0x4842494Cu, 0x4642494Cu };
    const uint8_t *odatas[2] = { libh, inner };
    DWORD osizes[2] = { sizeof(libh), (DWORD)ilen };
    return make_dxbc_raw(lib_dxbc, 2, otags, odatas, osizes);
}

/* DComp GUIDs */
static const GUID kIID_DCompDev1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
static const GUID kIID_DCompDesk = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };

typedef struct {
    HMODULE hd2d, hd3d, hd3d12, hdcomp, hdml, hd3dc, hd3drm, hddraw;
    ID2D1Factory1 *fac;
    ID3D11Device *d3d;
    ID3D11DeviceContext *d3dctx;
    IDXGIDevice *dxgi;
    ID2D1Device *dev;
    ID2D1DeviceContext *dc;
    void *dc2, *dc5, *dc6;
    ID2D1Bitmap1 *tgt, *bmp_red, *bmp_blue;
    IWICImagingFactory *wic;
    void *d3d12_dev;
    int titania_rt;
    /* d3dcompiler_47 */
    HRESULT (WINAPI *D3DCompile)(const void *, SIZE_T, const char *, const D3D_MACRO_L *, void *, const char *, const char *, UINT, UINT, void **, void **);
    HRESULT (WINAPI *D3DReflect)(const void *, SIZE_T, REFIID, void **);
    HRESULT (WINAPI *D3DLoadModule)(const void *, SIZE_T, void **);
    HRESULT (WINAPI *D3DCreateLinker)(void **);
    HRESULT (WINAPI *D3DCreateFLG)(UINT, void **);
    HRESULT (WINAPI *D3DDisassemble)(const void *, SIZE_T, UINT, const char *, void **);
    /* dcomp */
    HRESULT (WINAPI *DCompCreate)(void *, const GUID *, void **);
    HRESULT (WINAPI *DCompCreate2)(void *, const GUID *, void **);
    HRESULT (WINAPI *DCompCreate3)(void *, const GUID *, void **);
    HRESULT (WINAPI *DCompCreateEff)(void *, void **);
    HRESULT (WINAPI *DCompCompileEff)(void *, void **);
    HRESULT (WINAPI *DCompSerEff)(void *, void **);
    HRESULT (WINAPI *DCompDeserEff)(void *, void **);
    /* directml */
    HRESULT (WINAPI *DMLCreateDevice)(void *, uint32_t, const GUID *, void **);
    /* d3drm */
    HRESULT (WINAPI *D3DRMCreate)(void **);
    HRESULT (WINAPI *DDCreate)(GUID *, void **, void *);
    /* cached D3DKMT */
    LONG (WINAPI *KmtEnum2)(void *);
    LONG (WINAPI *KmtClose)(void *);
    LONG (WINAPI *KmtQAI)(void *);
    LONG (WINAPI *KmtGML)(void *);
    LONG (WINAPI *KmtCreateDev)(void *);
    LONG (WINAPI *KmtDestroyDev)(void *);
    LONG (WINAPI *KmtCreateCtx)(void *);
    LONG (WINAPI *KmtDestroyCtx)(void *);
    LONG (WINAPI *KmtCreateSync2)(void *);
    LONG (WINAPI *KmtDestroySync)(void *);
    LONG (WINAPI *KmtSig2)(void *);
    LONG (WINAPI *KmtWait2)(void *);
} D2dDmlCtx;

static int d2d_read_px(ID2D1DeviceContext *dc, ID2D1Bitmap1 *tgt, uint32_t *out, UINT32 w, UINT32 h) {
    D2D1_BITMAP_PROPERTIES1 sp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f,
                                   D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    ID2D1Bitmap1 *cpu = NULL;
    D2D1_SIZE_U sz = { w, h };
    typedef HRESULT (WINAPI *cb1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
    if (FAILED(((cb1_t)SLOT(dc, S_DC_CREATE_BMP1))(dc, sz, NULL, 0, &sp, &cpu)) || !cpu) return 0;
    D2D1_POINT_2U pt = { 0, 0 };
    D2D1_RECT_U rc = { 0, 0, w, h };
    HRESULT hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)cpu, &pt, (ID2D1Bitmap *)tgt, &rc);
    if (FAILED(hr)) { REL(cpu); return 0; }
    D2D1_MAPPED_RECT mr = { 0, NULL };
    hr = ID2D1Bitmap1_Map(cpu, D2D1_MAP_OPTIONS_READ, &mr);
    if (FAILED(hr)) { REL(cpu); return 0; }
    for (UINT32 y = 0; y < h; y++) memcpy(out + y * w, mr.bits + y * mr.pitch, w * 4);
    ID2D1Bitmap1_Unmap(cpu);
    REL(cpu);
    return 1;
}

static void d2d_dml_init(D2dDmlCtx *c) {
    memset(c, 0, sizeof(*c));
    c->titania_rt = is_titania();
    CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&c->wic);

    c->hd2d = LoadLibraryA("d2d1.dll");
    c->hd3d = LoadLibraryA("d3d11.dll");
    if (c->hd2d && c->hd3d) {
        typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
        typedef HRESULT (WINAPI *d3d_cd_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
        d2d_cf_t pD2D = (d2d_cf_t)(void *)GetProcAddress(c->hd2d, "D2D1CreateFactory");
        d3d_cd_t pD3D = (d3d_cd_t)(void *)GetProcAddress(c->hd3d, "D3D11CreateDevice");
        if (pD2D && pD3D && SUCCEEDED(pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1_L, NULL, (void **)&c->fac)) && c->fac) {
            HRESULT hr = pD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &c->d3d, NULL, &c->d3dctx);
            if (FAILED(hr) || !c->d3d)
                hr = pD3D(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &c->d3d, NULL, &c->d3dctx);
            if (SUCCEEDED(hr) && c->d3d) {
                ID3D11Device_QueryInterface(c->d3d, &IID_IDXGIDevice, (void **)&c->dxgi);
                if (c->dxgi && SUCCEEDED(ID2D1Factory1_CreateDevice(c->fac, c->dxgi, &c->dev)) && c->dev) {
                    if (SUCCEEDED(ID2D1Device_CreateDeviceContext(c->dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &c->dc)) && c->dc) {
                        IUnknown_QueryInterface((IUnknown *)c->dc, &kIID_ID2D1DeviceContext2, &c->dc2);
                        IUnknown_QueryInterface((IUnknown *)c->dc, &kIID_ID2D1DeviceContext5, &c->dc5);
                        IUnknown_QueryInterface((IUnknown *)c->dc, &kIID_ID2D1DeviceContext6, &c->dc6);
                        D2D1_BITMAP_PROPERTIES1 tp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
                        D2D1_BITMAP_PROPERTIES1 ip = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
                        D2D1_SIZE_U sz32 = { 32, 32 };
                        uint32_t red[32 * 32], blue[32 * 32];
                        for (int i = 0; i < 32 * 32; i++) { red[i] = 0xFFFF0000u; blue[i] = 0xFF0000FFu; }
                        typedef HRESULT (WINAPI *cb1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
                        ((cb1_t)SLOT(c->dc, S_DC_CREATE_BMP1))(c->dc, sz32, NULL, 0, &tp, &c->tgt);
                        ((cb1_t)SLOT(c->dc, S_DC_CREATE_BMP1))(c->dc, sz32, red, 32 * 4, &ip, &c->bmp_red);
                        ((cb1_t)SLOT(c->dc, S_DC_CREATE_BMP1))(c->dc, sz32, blue, 32 * 4, &ip, &c->bmp_blue);
                        if (c->tgt) ((void (WINAPI *)(void *, ID2D1Image *))SLOT(c->dc, S_DC_SET_TARGET))(c->dc, (ID2D1Image *)c->tgt);
                    }
                }
            }
        }
    }

    c->hd3dc = LoadLibraryA("d3dcompiler_47.dll");
    if (c->hd3dc) {
        c->D3DCompile      = (HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const D3D_MACRO_L *, void *, const char *, const char *, UINT, UINT, void **, void **))(void *)GetProcAddress(c->hd3dc, "D3DCompile");
        c->D3DReflect      = (HRESULT (WINAPI *)(const void *, SIZE_T, REFIID, void **))(void *)GetProcAddress(c->hd3dc, "D3DReflect");
        c->D3DLoadModule   = (HRESULT (WINAPI *)(const void *, SIZE_T, void **))(void *)GetProcAddress(c->hd3dc, "D3DLoadModule");
        c->D3DCreateLinker = (HRESULT (WINAPI *)(void **))(void *)GetProcAddress(c->hd3dc, "D3DCreateLinker");
        c->D3DCreateFLG    = (HRESULT (WINAPI *)(UINT, void **))(void *)GetProcAddress(c->hd3dc, "D3DCreateFunctionLinkingGraph");
        c->D3DDisassemble  = (HRESULT (WINAPI *)(const void *, SIZE_T, UINT, const char *, void **))(void *)GetProcAddress(c->hd3dc, "D3DDisassemble");
    }

    c->hdcomp = LoadLibraryA("dcomp.dll");
    if (c->hdcomp) {
        c->DCompCreate     = (HRESULT (WINAPI *)(void *, const GUID *, void **))(void *)GetProcAddress(c->hdcomp, "DCompositionCreateDevice");
        c->DCompCreate2    = (HRESULT (WINAPI *)(void *, const GUID *, void **))(void *)GetProcAddress(c->hdcomp, "DCompositionCreateDevice2");
        c->DCompCreate3    = (HRESULT (WINAPI *)(void *, const GUID *, void **))(void *)GetProcAddress(c->hdcomp, "DCompositionCreateDevice3");
        if (c->titania_rt) {
            c->DCompCreateEff  = (HRESULT (WINAPI *)(void *, void **))(void *)GetProcAddress(c->hdcomp, "CreateEffectDescription");
            c->DCompCompileEff = (HRESULT (WINAPI *)(void *, void **))(void *)GetProcAddress(c->hdcomp, "CompileEffectDescription");
            c->DCompSerEff     = (HRESULT (WINAPI *)(void *, void **))(void *)GetProcAddress(c->hdcomp, "SerializeEffectDescription");
            c->DCompDeserEff   = (HRESULT (WINAPI *)(void *, void **))(void *)GetProcAddress(c->hdcomp, "DeserializeEffectDescription");
        }
    }

    c->hdml = LoadLibraryA("directml.dll");
    if (c->hdml)
        c->DMLCreateDevice = (HRESULT (WINAPI *)(void *, uint32_t, const GUID *, void **))(void *)GetProcAddress(c->hdml, "DMLCreateDevice");
    if (!c->titania_rt && c->DMLCreateDevice) {
        c->hd3d12 = LoadLibraryA("d3d12.dll");
        if (c->hd3d12) {
            typedef HRESULT (WINAPI *d3d12_cd_t)(IUnknown *, UINT, const GUID *, void **);
            d3d12_cd_t p12 = (d3d12_cd_t)(void *)GetProcAddress(c->hd3d12, "D3D12CreateDevice");
            if (p12) (void)p12(NULL, 0xb000u /* D3D_FEATURE_LEVEL_11_0 */, &kIID_ID3D12Device_L, &c->d3d12_dev);
        }
    }

    c->hd3drm = LoadLibraryA("d3drm.dll");
    c->hddraw = LoadLibraryA("ddraw.dll");
    if (c->hd3drm && c->hddraw) {
        c->D3DRMCreate = (HRESULT (WINAPI *)(void **))(void *)GetProcAddress(c->hd3drm, "Direct3DRMCreate");
        c->DDCreate    = (HRESULT (WINAPI *)(GUID *, void **, void *))(void *)GetProcAddress(c->hddraw, "DirectDrawCreate");
    }

    {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        if (gdi) {
            typedef LONG (WINAPI *kmt_t)(void *);
            c->KmtEnum2       = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
            c->KmtClose       = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
            c->KmtQAI         = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
            c->KmtGML         = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTGetDisplayModeList");
            c->KmtCreateDev   = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
            c->KmtDestroyDev  = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
            c->KmtCreateCtx   = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTCreateContext");
            c->KmtDestroyCtx  = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyContext");
            c->KmtCreateSync2 = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
            c->KmtDestroySync = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
            c->KmtSig2        = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2");
            c->KmtWait2       = (kmt_t)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2");
        }
    }
}

static void d2d_dml_fini(D2dDmlCtx *c) {
    REL(c->d3d12_dev);
    REL(c->bmp_blue); REL(c->bmp_red); REL(c->tgt);
    REL(c->dc6); REL(c->dc5); REL(c->dc2);
    REL(c->dc); REL(c->dev); REL(c->dxgi);
    REL(c->d3dctx); REL(c->d3d); REL(c->fac);
    REL(c->wic);
    if (c->hd3d12) FreeLibrary(c->hd3d12);
    if (c->hd3drm) FreeLibrary(c->hd3drm);
    if (c->hddraw) FreeLibrary(c->hddraw);
    if (c->hdml)   FreeLibrary(c->hdml);
    if (c->hdcomp) FreeLibrary(c->hdcomp);
    if (c->hd3dc)  FreeLibrary(c->hd3dc);
    if (c->hd2d)   FreeLibrary(c->hd2d);
    if (c->hd3d)   FreeLibrary(c->hd3d);
}

static void d2d_dml_stage1(sf_config_t *cfg, D2dDmlCtx *c) {
    const char *pool = "d2d_dml";
    uint32_t step = 0;

    /* 1. D2D1 CreateColorContextFromWicColorContext(EXIF=2) + 21 built-in effects + LUT3D + BlendImage */
    if (c->dc && c->wic) {
        IWICColorContext *wcc = NULL;
        HRESULT hr = E_FAIL;
        UINT32 space = 99, psz = 0;
        int has_acsp = 0;
        if (SUCCEEDED(IWICImagingFactory_CreateColorContext(c->wic, &wcc)) && wcc) {
            if (SUCCEEDED(IWICColorContext_InitializeFromExifColorSpace(wcc, 2))) {
                ID2D1ColorContext *acc = NULL;
                typedef HRESULT (WINAPI *ccw_t)(void *, IWICColorContext *, ID2D1ColorContext **);
                hr = ((ccw_t)SLOT(c->dc, S_DC_CREATE_CC_WIC))(c->dc, wcc, &acc);
                if (SUCCEEDED(hr) && acc) {
                    space = ((UINT32 (WINAPI *)(void *))SLOT(acc, 4))(acc);
                    psz = ((UINT32 (WINAPI *)(void *))SLOT(acc, 5))(acc);
                    if (psz >= 128 && psz <= 65536) {
                        BYTE *pb = (BYTE *)malloc(psz);
                        if (pb) {
                            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, BYTE *, UINT32))SLOT(acc, 6))(acc, pb, psz)))
                                has_acsp = (memcmp(pb + 36, "acsp", 4) == 0);
                            free(pb);
                        }
                    }
                    REL(acc);
                }
            }
            IWICColorContext_Release(wcc);
        }
        sf_log_step(cfg, pool, 0, ++step, "d2d_cc_exif2", HR_NORM(hr), 0, "sp=%u,ge128=%d,acsp=%d",
                    space, psz >= 128, has_acsp);

        int ok_fx = 0;
        typedef HRESULT (WINAPI *ce_t)(void *, const GUID *, ID2D1Effect **);
        for (int i = 0; i < 21; i++) {
            ID2D1Effect *fx = NULL;
            if (SUCCEEDED(((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, kNew21FX[i], &fx)) && fx) {
                ok_fx++;
                REL(fx);
            }
        }
        ID2D1Effect *bad_fx = NULL;
        static const GUID kBadFX = { 0xdeadbeef, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
        HRESULT hr_badfx = ((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, &kBadFX, &bad_fx);
        REL(bad_fx);
        sf_log_step(cfg, pool, 0, ++step, "d2d_21_effects", ok_fx, 0, "bad=%lx", (unsigned long)hr_badfx);

        if (c->dc6 && c->bmp_red && c->tgt) {
            typedef void (WINAPI *bi_t)(void *, ID2D1Image *, UINT32, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32);
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
            D2D1_COLOR_F clr = { 0, 0, 1, 1 };
            ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &clr);
            ((bi_t)SLOT(c->dc6, S_DC6_BLEND_IMG))(c->dc6, (ID2D1Image *)c->bmp_red, 0 /* MULTIPLY */, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
            HRESULT hr_b = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);

            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
            ((bi_t)SLOT(c->dc6, S_DC6_BLEND_IMG))(c->dc6, (ID2D1Image *)c->bmp_red, 99, NULL, NULL, 0);
            HRESULT hr_badm = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
            sf_log_step(cfg, pool, 0, ++step, "d2d_blend_img", HR_NORM(hr_b), 0, "badm=%lx", (unsigned long)hr_badm);
        }

        /* d2d1_ink: CreateInk / CreateInkStyle / DrawInk / CreateSpriteBatch / DrawSpriteBatch / CreateImageSourceFromWic */
        if (c->dc2 && c->dc5 && c->tgt) {
            typedef HRESULT (WINAPI *ci_t)(void *, const D2D1_INK_PT_L *, void **);
            typedef HRESULT (WINAPI *cis_t)(void *, const D2D1_INK_STYLE_L *, void **);
            typedef void    (WINAPI *di_t)(void *, void *, ID2D1Brush *, void *);
            typedef HRESULT (WINAPI *csb_t)(void *, void **);
            typedef HRESULT (WINAPI *asb_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
            typedef void    (WINAPI *dsb_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
            typedef HRESULT (WINAPI *cisw_t)(void *, IWICBitmapSource *, UINT32, UINT32, void **);

            void *ink = NULL, *istyle = NULL, *sb = NULL, *imgsrc = NULL;
            D2D1_INK_PT_L p0 = { 2.f, 2.f, 2.f };
            volatile HRESULT hi_nul = E_FAIL;
            DWORD exc_ink = 0;
            SF_TRY { hi_nul = ((ci_t)SLOT(c->dc2, S_DC2_CREATE_INK))(c->dc2, NULL, &ink); } SF_CATCH(exc_ink) { hi_nul = (HRESULT)exc_ink; } SF_TRY_END;
            HRESULT hi = ((ci_t)SLOT(c->dc2, S_DC2_CREATE_INK))(c->dc2, &p0, &ink);
            D2D1_INK_STYLE_L sp = { 0, { { { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f } } } };
            HRESULT his = ((cis_t)SLOT(c->dc2, S_DC2_CREATE_INK_STYLE))(c->dc2, &sp, &istyle);
            UINT32 segs = 0;
            HRESULT hr_draw_ink = E_FAIL;
            if (SUCCEEDED(hi) && ink) {
                D2D1_INK_SEG_L seg = { { 10.f, 4.f, 2.f }, { 20.f, 20.f, 2.f }, { 28.f, 28.f, 2.f } };
                ((HRESULT (WINAPI *)(void *, const D2D1_INK_SEG_L *, UINT32))SLOT(ink, 6))(ink, &seg, 1);
                segs = ((UINT32 (WINAPI *)(void *))SLOT(ink, 10))(ink);
                ID2D1SolidColorBrush *br = NULL;
                D2D1_COLOR_F redc = { 1.f, 0.f, 0.f, 1.f };
                if (SUCCEEDED(ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)c->dc, &redc, NULL, &br)) && br) {
                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                    D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &cl);
                    ((di_t)SLOT(c->dc2, S_DC2_DRAW_INK))(c->dc2, ink, (ID2D1Brush *)br, istyle);
                    hr_draw_ink = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                    REL(br);
                }
            }
            HRESULT hsb = ((csb_t)SLOT(c->dc5, S_DC3_CREATE_SB))(c->dc5, &sb);
            HRESULT hr_dsb = E_FAIL;
            if (SUCCEEDED(hsb) && sb && c->bmp_red) {
                D2D1_RECT_F dst = { 0.f, 0.f, 16.f, 16.f };
                D2D1_RECT_U src = { 0, 0, 16, 16 };
                ((asb_t)SLOT(sb, 4))(sb, 1, &dst, &src, NULL, NULL, sizeof(dst), sizeof(src), 0, 0);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)c->dc, D2D1_ANTIALIAS_MODE_ALIASED);
                ((dsb_t)SLOT(c->dc5, S_DC3_DRAW_SB))(c->dc5, sb, 0, 1, (ID2D1Bitmap *)c->bmp_red, 1, 1 /* CLAMP_TO_SOURCE_RECTANGLE */);
                ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)c->dc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
                hr_dsb = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
            }
            HRESULT hwic_is = E_FAIL;
            IWICBitmap *wb = NULL;
            if (SUCCEEDED(IWICImagingFactory_CreateBitmap(c->wic, 4, 4, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb)) && wb) {
                hwic_is = ((cisw_t)SLOT(c->dc2, S_DC2_CREATE_IMGSRC_WIC))(c->dc2, (IWICBitmapSource *)wb, 0, 1, &imgsrc);
                IWICBitmap_Release(wb);
            }
            REL(imgsrc); REL(sb); REL(istyle); REL(ink);
            sf_log_step(cfg, pool, 0, ++step, "d2d_ink_sb", HR_NORM(hi), 0,
                        "nul=%lx,st=%lx,seg=%u,di=%lx,sb=%lx/%lx,is=%lx",
                        (unsigned long)hi_nul, (unsigned long)his, segs, (unsigned long)hr_draw_ink,
                        (unsigned long)hsb, (unsigned long)hr_dsb, (unsigned long)hwic_is);
        }
    }

    /* 2. D3DKMT QueryAdapterInfo & GetDisplayModeList */
    if (c->KmtEnum2 && c->KmtClose && c->KmtQAI && c->KmtGML) {
        KMT_AI_L ads[16];
        memset(ads, 0, sizeof(ads));
        KMT_EA2_L ea = { 16, ads };
        volatile LONG st_e = -1;
        DWORD exc_k = 0;
        SF_TRY { st_e = c->KmtEnum2(&ea); } SF_CATCH(exc_k) { st_e = (LONG)exc_k; } SF_TRY_END;
        if (!exc_k && st_e == 0 && ea.NumAdapters > 0) {
            UINT ha = ads[0].hAdapter;
            KMT_GML_L ml = { ha, 0, NULL, 0 };
            volatile LONG st_cnt = -1, st_sm = 0, st_fill = 0;
            int mode_ok = 0;
            SF_TRY {
                st_cnt = c->KmtGML(&ml);
                if (st_cnt == 0 && ml.ModeCount > 0 && ml.ModeCount <= 4096) {
                    KMT_DM_L *ms = (KMT_DM_L *)calloc(ml.ModeCount, 64);
                    if (ms) {
                        KMT_GML_L msm = { ha, 0, ms, 0 };
                        st_sm = c->KmtGML(&msm);
                        ml.pModeList = ms;
                        st_fill = c->KmtGML(&ml);
                        mode_ok = (st_fill == 0 && ms[0].Width > 0 && ms[0].Height > 0);
                        free(ms);
                    }
                }
            } SF_CATCH(exc_k) { st_cnt = (LONG)exc_k; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, ++step, "d3dkmt_modes", st_cnt, 0, "has=%d,sm=%lx,ok=%d",
                        ml.ModeCount > 0, (unsigned long)st_sm, mode_ok);

            KMT_CDM_L cdm; memset(&cdm, 0, sizeof(cdm));
            KMT_QAI_L qai = { ha, 9, &cdm, sizeof(cdm) };
            volatile LONG s9 = -1, s45 = -1, s46 = -1, s68 = -1, s61 = -1, s62 = -1, s63 = -1, s64 = -1;
            UINT wc45 = 0, wc46 = 0, wc68 = 0;
            BYTE perf[512]; memset(perf, 0, sizeof(perf));
            SF_TRY {
                s9 = c->KmtQAI(&qai);
                qai.Type = 45; qai.pPrivateDriverData = &wc45; qai.PrivateDriverDataSize = 4; s45 = c->KmtQAI(&qai);
                qai.Type = 46; qai.pPrivateDriverData = &wc46; qai.PrivateDriverDataSize = 4; s46 = c->KmtQAI(&qai);
                qai.Type = 68; qai.pPrivateDriverData = &wc68; qai.PrivateDriverDataSize = 4; s68 = c->KmtQAI(&qai);
                qai.Type = 61; qai.pPrivateDriverData = perf; qai.PrivateDriverDataSize = 56; s61 = c->KmtQAI(&qai);
                qai.Type = 62; qai.pPrivateDriverData = perf; qai.PrivateDriverDataSize = 64; s62 = c->KmtQAI(&qai);
                qai.Type = 63; qai.pPrivateDriverData = perf; qai.PrivateDriverDataSize = 40; s63 = c->KmtQAI(&qai);
                qai.Type = 64; qai.pPrivateDriverData = perf; qai.PrivateDriverDataSize = 132; s64 = c->KmtQAI(&qai);
            } SF_CATCH(exc_k) { (void)exc_k; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, ++step, "d3dkmt_qai", s9 == 0, 0,
                        "c=%d,%d,%d,p=%d,%d,%d,%d",
                        s45 == 0, s46 == 0, s68 == 0, s61 == 0, s62 == 0, s63 == 0, s64 == 0);

            for (ULONG i = 0; i < ea.NumAdapters && i < 16; i++) {
                UINT ca = ads[i].hAdapter;
                SF_TRY { c->KmtClose(&ca); } SF_CATCH(exc_k) { (void)exc_k; } SF_TRY_END;
            }
        } else {
            sf_log_step(cfg, pool, 0, ++step, "d3dkmt_modes", st_e, 0, "n=0");
            sf_log_step(cfg, pool, 0, ++step, "d3dkmt_qai", 0, 0, "n=0");
        }
    }

    /* 3. DCompositionCreateDevice2/3 IIDs + CreateEffectDescription..Deserialize */
    if (c->DCompCreate2 && c->DCompCreate3) {
        volatile HRESULT h2u = E_FAIL, h3u = E_FAIL, h2d = E_FAIL, h21 = E_FAIL;
        int z2 = 0, z3 = 0;
        volatile DWORD exc_d = 0;
        void *p = (void *)(uintptr_t)1;
        SF_TRY { h2u = c->DCompCreate2(NULL, &IID_IUnknown, &p); } SF_CATCH(exc_d) { h2u = (HRESULT)exc_d; p = NULL; } SF_TRY_END;
        z2 = (p == NULL);
        if (!exc_d && SUCCEEDED(h2u) && p && p != (void *)(uintptr_t)1) { REL(p); }
        exc_d = 0;
        p = (void *)(uintptr_t)1;
        SF_TRY { h3u = c->DCompCreate3(NULL, &IID_IUnknown, &p); } SF_CATCH(exc_d) { h3u = (HRESULT)exc_d; p = NULL; } SF_TRY_END;
        z3 = (p == NULL);
        if (!exc_d && SUCCEEDED(h3u) && p && p != (void *)(uintptr_t)1) { REL(p); }
        void *desk = NULL, *d1 = NULL;
        exc_d = 0;
        SF_TRY { h2d = c->DCompCreate2(NULL, &kIID_DCompDesk, &desk); } SF_CATCH(exc_d) { h2d = (HRESULT)exc_d; desk = NULL; } SF_TRY_END;
        exc_d = 0;
        SF_TRY { h21 = c->DCompCreate2(NULL, &kIID_DCompDev1, &d1); } SF_CATCH(exc_d) { h21 = (HRESULT)exc_d; d1 = NULL; } SF_TRY_END;
        REL(desk); REL(d1);
        sf_log_step(cfg, pool, 0, ++step, "dcomp_create_iids", HR_NORM(h2u), 0,
                    "z=%d/%d,h3u=%lx,hd=%lx,h1=%lx", z2, z3, (unsigned long)h3u, (unsigned long)h2d, (unsigned long)h21);
    }
    if (c->DCompCreateEff && c->DCompCompileEff && c->DCompSerEff && c->DCompDeserEff) {
        volatile HRESULT hr_nul = E_FAIL, h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        DWORD exc_dc = 0;
        SF_TRY { hr_nul = c->DCompCreateEff(NULL, NULL); } SF_CATCH(exc_dc) { hr_nul = (HRESULT)exc_dc; } SF_TRY_END;
        const char *hlsl = "float4 main(float4 pos : SV_POSITION) : SV_TARGET { return float4(1, 0, 0, 1); }";
        void *eff = NULL, *comp = NULL, *ser = NULL, *rest = NULL;
        int match = 0;
        SF_TRY {
            h1 = c->DCompCreateEff((void *)hlsl, &eff);
            h2 = (SUCCEEDED(h1) && eff) ? c->DCompCompileEff(eff, &comp) : E_FAIL;
            h3 = (SUCCEEDED(h2) && comp) ? c->DCompSerEff(comp, &ser) : E_FAIL;
            h4 = (SUCCEEDED(h3) && ser) ? c->DCompDeserEff(ser, &rest) : E_FAIL;
            if (SUCCEEDED(h4) && comp && rest) {
                typedef SIZE_T (WINAPI *gbs_t)(void *);
                typedef void * (WINAPI *gbp_t)(void *);
                SIZE_T s1 = ((gbs_t)SLOT(comp, 4))(comp), s2 = ((gbs_t)SLOT(rest, 4))(rest);
                const void *p1 = ((gbp_t)SLOT(comp, 3))(comp), *p2 = ((gbp_t)SLOT(rest, 3))(rest);
                match = (s1 == s2 && s1 >= 32 && p1 && p2 && memcmp(p1, p2, s1) == 0);
            }
        } SF_CATCH(exc_dc) { h4 = (HRESULT)exc_dc; } SF_TRY_END;
        REL(rest); REL(ser); REL(comp); REL(eff);
        sf_log_step(cfg, pool, 0, ++step, "dcomp_eff_desc", HR_NORM(h4), 0, "nul=%lx,m=%d", (unsigned long)hr_nul, match);
    } else {
        sf_log_step(cfg, pool, 0, ++step, "dcomp_eff_desc", 0, 0, "present=0");
    }
}

static void d2d_dml_stage2(sf_config_t *cfg, D2dDmlCtx *c) {
    const char *pool = "d2d_dml";

    /* Precompile VS once for ID3D11Linker steps */
    void *vs_blob = NULL;
    if (c->D3DCompile) {
        const char *vs_src =
            "cbuffer C0 : register(b0) { float4 scale; };\n"
            "struct VIn { float4 pos : POSITION; float4 col : COLOR; };\n"
            "struct VOut { float4 pos : SV_Position; float4 col : COLOR; };\n"
            "VOut main(VIn i) { VOut o; o.pos = i.pos * scale; o.col = i.col; return o; }\n";
        void *err = NULL;
        c->D3DCompile(vs_src, strlen(vs_src), "vs.hlsl", NULL, NULL, "main", "vs_5_0", 0, 0, &vs_blob, &err);
        REL(err);
    }
    uint8_t movc_lib[1024];
    size_t movc_len = build_dxbc_movc_lib(movc_lib);

    /* Create one hidden HWND for DComp CreateSurfaceFromHwnd */
    HWND dcomp_hw = CreateWindowExA(0, "STATIC", "p8s3_dc", WS_POPUP, 0, 0, 48, 48, NULL, NULL, NULL, NULL);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x33330003ULL);

        /* Per-seed DComp device & 3 visuals */
        void *dcomp_dev = NULL, *dcomp_vis[3] = { NULL, NULL, NULL }, *dcomp_surf = NULL;
        if (c->DCompCreate && SUCCEEDED(c->DCompCreate(NULL, &kIID_DCompDev1, &dcomp_dev)) && dcomp_dev) {
            typedef HRESULT (WINAPI *cv_t)(void *, void **);
            for (int i = 0; i < 3; i++) ((cv_t)SLOT(dcomp_dev, 7))(dcomp_dev, &dcomp_vis[i]);
        }

        /* Per-seed DirectML device & operators (real ID3D12Device on Win11; lightweight mock only on Titania) */
        MockD3D12L md12 = { g_md12_vtbl, 1 };
        void *dml_parent = c->d3d12_dev ? c->d3d12_dev : (c->titania_rt ? (void *)&md12 : NULL);
        void *dml_dev = NULL, *op_add = NULL, *op_relu = NULL;
        if (c->DMLCreateDevice && dml_parent && SUCCEEDED(c->DMLCreateDevice(dml_parent, 0, &kIID_IDMLDevice1_L, &dml_dev)) && dml_dev) {
            uint32_t dims[4] = { 1, 1, 1, 4 };
            DML_BT_L bt = { 1, 0, 4, dims, NULL, 16, 0 };
            DML_TD_L td = { 1, &bt };
            DML_ADD_D ad = { &td, &td, &td }; DML_OD_L aod = { 4, &ad };
            DML_RELU_D rd = { &td, &td }; DML_OD_L rod = { 44, &rd };
            typedef HRESULT (WINAPI *co_t)(void *, const DML_OD_L *, const GUID *, void **);
            ((co_t)SLOT(dml_dev, 8))(dml_dev, &aod, &kIID_IDMLOperator_L, &op_add);
            ((co_t)SLOT(dml_dev, 8))(dml_dev, &rod, &kIID_IDMLOperator_L, &op_relu);
        }

        for (uint32_t step = 1; step <= cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 9u;
            sf_set_ctx(cfg, pool, seed, step, "stage2");

            if (op == 0) {
                /* RegisterEffectFromStream + GetDpi + CreateTransformNodeFromEffect + Unregister */
                if (c->fac && c->dc) {
                    GUID clsid = { 0x11223344u, 0x5566u, (uint16_t)(0x7700u + (seed & 0xFFu)),
                                   { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, (uint8_t)step, 0x09 } };
                    static const char xml_u8[] = "\xEF\xBB\xBF<?xml version='1.0'?><Effect>"
                        "<Property name='DisplayName' type='string' value='P8S3FX'/>"
                        "<Property name='Author' type='string' value='T'/>"
                        "<Property name='Category' type='string' value='T'/>"
                        "<Property name='Description' type='string' value='T'/>"
                        "<Inputs></Inputs></Effect>";
                    IStream *st = make_mem_stream(xml_u8, sizeof(xml_u8) - 1);
                    typedef HRESULT (WINAPI *rfs_t)(void *, const GUID *, IStream *, const void *, UINT32, void *);
                    typedef HRESULT (WINAPI *ce_t)(void *, const GUID *, ID2D1Effect **);
                    HRESULT hr = st ? ((rfs_t)SLOT(c->fac, 22))(c->fac, &clsid, st, NULL, 0, (void *)custom_fx_factory) : E_FAIL;
                    REL(st);
                    HRESULT hr_ce = E_FAIL;
                    int dpi_ok = 0;
                    if (SUCCEEDED(hr)) {
                        ID2D1RenderTarget_SetDpi((ID2D1RenderTarget *)c->dc, 144.0f, 192.0f);
                        g_p8_ectx_dx = g_p8_ectx_dy = 0.0f; g_p8_tn_hr = E_FAIL;
                        ID2D1Effect *ce = NULL;
                        hr_ce = ((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, &clsid, &ce);
                        dpi_ok = (fabsf(g_p8_ectx_dx - 144.0f) < 0.1f && fabsf(g_p8_ectx_dy - 192.0f) < 0.1f && SUCCEEDED(g_p8_tn_hr));
                        REL(ce);
                        ID2D1Factory1_UnregisterEffect(c->fac, &clsid);
                        ID2D1RenderTarget_SetDpi((ID2D1RenderTarget *)c->dc, 96.0f, 96.0f);
                    }
                    sf_log_step(cfg, pool, seed, step, "d2d_reg_stream", HR_NORM(hr), 0, "ce=%lx,dpi=%d",
                                (unsigned long)hr_ce, dpi_ok);
                } else {
                    sf_log_step(cfg, pool, seed, step, "d2d_reg_stream", 0, 0, "skip=1");
                }
            } else if (op == 1) {
                /* LookupTable3D or CrossFade/ChromaKey/ColorManagement render */
                uint32_t sub = sf_rng_u32(&r) % 3u;
                if (c->dc && c->dc5 && c->tgt && c->bmp_red && c->bmp_blue) {
                    typedef HRESULT (WINAPI *ce_t)(void *, const GUID *, ID2D1Effect **);
                    typedef void    (WINAPI *si_t)(void *, UINT32, ID2D1Image *, BOOL);
                    typedef HRESULT (WINAPI *sv_t)(void *, UINT32, UINT32, const BYTE *, UINT32);
                    typedef void    (WINAPI *go_t)(void *, ID2D1Image **);
                    typedef void    (WINAPI *di_t)(void *, ID2D1Image *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32);
                    HRESULT hr = E_FAIL;
                    int pix_ok = 0;
                    uint32_t px[32 * 32];
                    if (sub == 0) {
                        BYTE lut_d[32];
                        for (int b = 0; b < 2; b++)
                            for (int g = 0; g < 2; g++)
                                for (int rr = 0; rr < 2; rr++) {
                                    int idx = (b * 4 + g * 2 + rr) * 4;
                                    lut_d[idx + 0] = (BYTE)(b * 255); lut_d[idx + 1] = (BYTE)(g * 255);
                                    lut_d[idx + 2] = (BYTE)(rr * 255); lut_d[idx + 3] = 255;
                                }
                        UINT32 ext[3] = { 2, 2, 2 }, str[2] = { 8, 16 };
                        typedef HRESULT (WINAPI *clut_t)(void *, UINT32, const UINT32 *, const BYTE *, UINT32, const UINT32 *, void **);
                        void *lut = NULL;
                        hr = ((clut_t)SLOT(c->dc5, S_DC2_CREATE_LUT3D))(c->dc5, 1, ext, lut_d, 32, str, &lut);
                        if (SUCCEEDED(hr) && lut) {
                            ID2D1Effect *fx = NULL;
                            if (SUCCEEDED(((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, &kFX_LookupTable3D, &fx)) && fx) {
                                ((si_t)SLOT(fx, S_FX_SET_IN))(fx, 0, (ID2D1Image *)c->bmp_red, TRUE);
                                ((sv_t)SLOT(fx, S_FX_SET_VAL))(fx, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&lut, sizeof(lut));
                                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                                D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &cl);
                                ID2D1Image *oi = NULL; ((go_t)SLOT(fx, S_FX_GET_OUT))(fx, &oi);
                                ((di_t)SLOT(c->dc, S_DC_DRAW_IMAGE))(c->dc, oi, NULL, NULL, 0, 0);
                                REL(oi);
                                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                                if (SUCCEEDED(hr) && d2d_read_px(c->dc, c->tgt, px, 32, 32))
                                    pix_ok = ((px[16 * 32 + 16] & 0xFFu) > 200 && ((px[16 * 32 + 16] >> 16) & 0xFFu) < 40);
                                REL(fx);
                            }
                            REL(lut);
                        }
                    } else if (sub == 1) {
                        ID2D1Effect *fx = NULL;
                        hr = ((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, &kFX_CrossFade, &fx);
                        if (SUCCEEDED(hr) && fx) {
                            ((si_t)SLOT(fx, S_FX_SET_IN))(fx, 0, (ID2D1Image *)c->bmp_red, TRUE);
                            ((si_t)SLOT(fx, S_FX_SET_IN))(fx, 1, (ID2D1Image *)c->bmp_blue, TRUE);
                            float w = 0.5f;
                            ((sv_t)SLOT(fx, S_FX_SET_VAL))(fx, 0, D2D1_PROPERTY_TYPE_FLOAT, (const BYTE *)&w, 4);
                            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                            D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &cl);
                            ID2D1Image *oi = NULL; ((go_t)SLOT(fx, S_FX_GET_OUT))(fx, &oi);
                            ((di_t)SLOT(c->dc, S_DC_DRAW_IMAGE))(c->dc, oi, NULL, NULL, 0, 0);
                            REL(oi);
                            hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                            D2D1_RECT_F ir = { 4.f, 4.f, 12.f, 12.f };
                            UINT32 ninv = 0;
                            if (SUCCEEDED(ID2D1DeviceContext_InvalidateEffectInputRectangle(c->dc, fx, 0, &ir)))
                                ID2D1DeviceContext_GetEffectInvalidRectangleCount(c->dc, fx, &ninv);
                            pix_ok = (ninv >= 1);
                            REL(fx);
                        }
                    } else {
                        uint8_t icc[368];
                        build_rb_swap_icc(icc, sizeof(icc));
                        ID2D1ColorContext *scc = NULL, *dcc = NULL;
                        typedef HRESULT (WINAPI *ccc_t)(void *, UINT32, const BYTE *, UINT32, ID2D1ColorContext **);
                        hr = ((ccc_t)SLOT(c->dc, S_DC_CREATE_CC))(c->dc, D2D1_COLOR_SPACE_CUSTOM, icc, 368, &scc);
                        ((ccc_t)SLOT(c->dc, S_DC_CREATE_CC))(c->dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &dcc);
                        if (SUCCEEDED(hr) && scc && dcc) {
                            ID2D1Effect *cm = NULL;
                            if (SUCCEEDED(((ce_t)SLOT(c->dc, S_DC_CREATE_EFFECT))(c->dc, &kFX_ColorManagement, &cm)) && cm) {
                                ((si_t)SLOT(cm, S_FX_SET_IN))(cm, 0, (ID2D1Image *)c->bmp_red, TRUE);
                                ((sv_t)SLOT(cm, S_FX_SET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&scc, sizeof(scc));
                                ((sv_t)SLOT(cm, S_FX_SET_VAL))(cm, 2, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&dcc, sizeof(dcc));
                                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                                D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &cl);
                                ID2D1Image *oi = NULL; ((go_t)SLOT(cm, S_FX_GET_OUT))(cm, &oi);
                                ((di_t)SLOT(c->dc, S_DC_DRAW_IMAGE))(c->dc, oi, NULL, NULL, 0, 0);
                                REL(oi);
                                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                                if (SUCCEEDED(hr) && d2d_read_px(c->dc, c->tgt, px, 32, 32))
                                    pix_ok = ((px[16 * 32 + 16] & 0xFFu) > 190);
                                REL(cm);
                            }
                        }
                        REL(scc); REL(dcc);
                    }
                    sf_log_step(cfg, pool, seed, step, "d2d_fx_render", HR_NORM(hr), 0, "sub=%u,ok=%d", sub, pix_ok);
                } else {
                    sf_log_step(cfg, pool, seed, step, "d2d_fx_render", 0, 0, "skip=1");
                }
            } else if (op == 2) {
                /* CommandList BoundsSink: GdiMetafile1 / GradientMesh / Ink+SpriteBatch */
                uint32_t kind = sf_rng_u32(&r) % 3u;
                if (c->fac && c->dc && c->dc2 && c->dc5 && c->tgt) {
                    ID2D1CommandList *cl = NULL;
                    HRESULT hr = ID2D1DeviceContext_CreateCommandList(c->dc, &cl);
                    D2D1_RECT_F bnd = { 0, 0, 0, 0 };
                    if (SUCCEEDED(hr) && cl) {
                        ((void (WINAPI *)(void *, ID2D1Image *))SLOT(c->dc, S_DC_SET_TARGET))(c->dc, (ID2D1Image *)cl);
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                        if (kind == 1) {
                            struct { D2D1_POINT_2F p[16]; D2D1_COLOR_F c00, c03, c30, c33; UINT32 t, l, b, r2; } patch;
                            memset(&patch, 0, sizeof(patch));
                            for (int rr = 0; rr < 4; rr++)
                                for (int cc = 0; cc < 4; cc++) {
                                    patch.p[rr * 4 + cc].x = 10.0f + cc * 10.0f;
                                    patch.p[rr * 4 + cc].y = 20.0f + rr * 5.0f;
                                }
                            void *gm = NULL;
                            typedef HRESULT (WINAPI *cgm_t)(void *, const void *, UINT32, void **);
                            if (SUCCEEDED(((cgm_t)SLOT(c->dc2, S_DC2_CREATE_GM))(c->dc2, &patch, 1, &gm)) && gm) {
                                ((void (WINAPI *)(void *, void *))SLOT(c->dc2, S_DC2_DRAW_GM))(c->dc2, gm);
                                REL(gm);
                            }
                        } else if (kind == 2) {
                            typedef HRESULT (WINAPI *ci_t)(void *, const D2D1_INK_PT_L *, void **);
                            typedef void    (WINAPI *di_t)(void *, void *, ID2D1Brush *, void *);
                            typedef HRESULT (WINAPI *csb_t)(void *, void **);
                            typedef HRESULT (WINAPI *asb_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
                            typedef void    (WINAPI *dsb_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
                            D2D1_INK_PT_L p0 = { 4.f, 6.f, 2.f };
                            void *ink = NULL, *sb = NULL;
                            ID2D1SolidColorBrush *br = NULL;
                            D2D1_COLOR_F clr = { 0.f, 1.f, 0.f, 1.f };
                            if (SUCCEEDED(((ci_t)SLOT(c->dc2, S_DC2_CREATE_INK))(c->dc2, &p0, &ink)) && ink &&
                                SUCCEEDED(ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)c->dc, &clr, NULL, &br)) && br) {
                                D2D1_INK_SEG_L seg = { { 10.f, 8.f, 2.f }, { 16.f, 14.f, 2.f }, { 22.f, 18.f, 2.f } };
                                ((HRESULT (WINAPI *)(void *, const D2D1_INK_SEG_L *, UINT32))SLOT(ink, 6))(ink, &seg, 1);
                                ((di_t)SLOT(c->dc2, S_DC2_DRAW_INK))(c->dc2, ink, (ID2D1Brush *)br, NULL);
                            }
                            if (c->bmp_red && SUCCEEDED(((csb_t)SLOT(c->dc5, S_DC3_CREATE_SB))(c->dc5, &sb)) && sb) {
                                D2D1_RECT_F dst = { 2.f, 4.f, 24.f, 20.f };
                                ((asb_t)SLOT(sb, 4))(sb, 1, &dst, NULL, NULL, NULL, sizeof(dst), 0, 0, 0);
                                ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)c->dc, D2D1_ANTIALIAS_MODE_ALIASED);
                                ((dsb_t)SLOT(c->dc5, S_DC3_DRAW_SB))(c->dc5, sb, 0, 1, (ID2D1Bitmap *)c->bmp_red, 1, 0);
                                ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)c->dc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
                            }
                            REL(sb); REL(br); REL(ink);
                        } else {
                            uint8_t emf[120]; build_min_emf(emf);
                            IStream *stm = make_mem_stream(emf, sizeof(emf));
                            void *mf = NULL;
                            typedef HRESULT (WINAPI *cmf_t)(void *, IUnknown *, void **);
                            if (stm && SUCCEEDED(((cmf_t)SLOT(c->fac, 21))(c->fac, (IUnknown *)stm, &mf)) && mf) {
                                D2D1_RECT_F src = { 5.f, 10.f, 25.f, 22.f };
                                ((void (WINAPI *)(void *, void *, const D2D1_RECT_F *, const D2D1_RECT_F *))SLOT(c->dc2, S_DC2_DRAW_MF1))(c->dc2, mf, NULL, &src);
                                REL(mf);
                            }
                            REL(stm);
                        }
                        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                        hr = ((HRESULT (WINAPI *)(void *))SLOT(cl, 5))(cl);
                        ((void (WINAPI *)(void *, ID2D1Image *))SLOT(c->dc, S_DC_SET_TARGET))(c->dc, (ID2D1Image *)c->tgt);
                        if (SUCCEEDED(hr)) hr = ID2D1DeviceContext_GetImageLocalBounds(c->dc, (ID2D1Image *)cl, &bnd);
                        REL(cl);
                    }
                    sf_log_step(cfg, pool, seed, step, "d2d_cl_bounds", HR_NORM(hr), 0, "k=%u,b=%d,%d,%d,%d",
                                kind, (int)lroundf(bnd.left), (int)lroundf(bnd.top),
                                (int)lroundf(bnd.right), (int)lroundf(bnd.bottom));
                } else {
                    sf_log_step(cfg, pool, seed, step, "d2d_cl_bounds", 0, 0, "skip=1");
                }
            } else if (op == 3) {
                /* D2D1 SVG <clipPath> / <symbol> / gradient href */
                static const char *const kSvgs[3] = {
                    "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'><defs><linearGradient id='b'><stop offset='0' stop-color='#ff0000'/><stop offset='1' stop-color='#0000ff'/></linearGradient><linearGradient id='d' href='#b' x1='0' y1='0' x2='1' y2='0'/><linearGradient id='c' href='#c'/></defs><rect width='32' height='32' fill='url(#d)'/><rect width='4' height='4' fill='url(#c)'/></svg>",
                    "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'><defs><clipPath id='cp'><rect x='0' y='0' width='16' height='32'/></clipPath></defs><rect width='32' height='32' fill='#ff0000' clip-path='url(#cp)'/></svg>",
                    "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'><symbol id='s' viewBox='0 0 10 10'><rect width='10' height='10' fill='#0000ff'/></symbol><use href='#s' width='32' height='32'/></svg>"
                };
                int si2 = (int)(sf_rng_u32(&r) % 3u);
                if (c->dc && c->dc5 && c->tgt) {
                    IStream *st = make_mem_stream(kSvgs[si2], strlen(kSvgs[si2]));
                    D2D1_SIZE_F vp = { 32.f, 32.f };
                    void *doc = NULL;
                    typedef HRESULT (WINAPI *csvg_t)(void *, IStream *, D2D1_SIZE_F, void **);
                    HRESULT hr = st ? ((csvg_t)SLOT(c->dc5, S_DC5_CREATE_SVG))(c->dc5, st, vp, &doc) : E_FAIL;
                    REL(st);
                    if (SUCCEEDED(hr) && doc) {
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                        D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)c->dc, &cl);
                        ((void (WINAPI *)(void *, void *))SLOT(c->dc5, S_DC5_DRAW_SVG))(c->dc5, doc);
                        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                        REL(doc);
                    }
                    sf_log_step(cfg, pool, seed, step, "d2d_svg_draw", HR_NORM(hr), 0, "k=%d", si2);
                } else {
                    sf_log_step(cfg, pool, seed, step, "d2d_svg_draw", 0, 0, "skip=1");
                }
            } else if (op == 4) {
                /* DirectML CompileGraph DAG or cycle rejection + RecordDispatch */
                int make_cycle = (int)(sf_rng_u32(&r) & 1u);
                if (dml_dev && op_add && op_relu) {
                    typedef HRESULT (WINAPI *cg_t)(void *, const DML_GRAPH_D *, uint32_t, const GUID *, void **);
                    void *comp = NULL;
                    HRESULT hr = E_FAIL;
                    int out_ok = 0;
                    if (make_cycle) {
                        DML_ON_L n0 = { op_relu, "c0" }, n1 = { op_relu, "c1" };
                        DML_GN_L nodes[2] = { { 1, &n0 }, { 1, &n1 } };
                        DML_ME_L e0 = { 0, 0, 1, 0, NULL }, e1 = { 1, 0, 0, 0, NULL };
                        DML_GE_L ies[2] = { { 3, &e0 }, { 3, &e1 } };
                        DML_OE_L oe = { 1, 0, 0, NULL }; DML_GE_L oes[1] = { { 2, &oe } };
                        DML_GRAPH_D g = { 0, 1, 2, nodes, 0, NULL, 1, oes, 2, ies };
                        hr = ((cg_t)SLOT(dml_dev, 17))(dml_dev, &g, 0, &kIID_IDMLCompiled_L, &comp);
                    } else {
                        float cvals[4] = { 10.f, -5.f, 3.f, -10.f };
                        DML_CN_L cn = { sizeof(cvals), cvals, "b" };
                        DML_ON_L n1 = { op_add, "a" }, n2 = { op_relu, "r" };
                        DML_GN_L nodes[3] = { { 2, &cn }, { 1, &n1 }, { 1, &n2 } };
                        DML_IE_L ie0 = { 0, 1, 0, NULL }; DML_GE_L in_e[1] = { { 1, &ie0 } };
                        DML_ME_L m0 = { 0, 0, 1, 1, NULL }, m1 = { 1, 0, 2, 0, NULL };
                        DML_GE_L mid_e[2] = { { 3, &m0 }, { 3, &m1 } };
                        DML_OE_L o0 = { 2, 0, 0, NULL }; DML_GE_L out_e[1] = { { 2, &o0 } };
                        DML_GRAPH_D g = { 1, 1, 3, nodes, 1, in_e, 1, out_e, 2, mid_e };
                        hr = ((cg_t)SLOT(dml_dev, 17))(dml_dev, &g, 0, &kIID_IDMLCompiled_L, &comp);
                        if (SUCCEEDED(hr) && comp) {
                            DML_BP_L bp; memset(&bp, 0, sizeof(bp));
                            ((DML_BP_L *(WINAPI *)(void *, DML_BP_L *))SLOT(comp, 8))(comp, &bp);
                            if (c->titania_rt && !c->d3d12_dev) {
                                void *rec = NULL, *bt = NULL;
                                DML_BTD_L btd = { comp, 0, 0, bp.RequiredDescriptorCount };
                                ((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(dml_dev, 11))(dml_dev, &kIID_IDMLCmdRec_L, &rec);
                                ((HRESULT (WINAPI *)(void *, const DML_BTD_L *, const GUID *, void **))SLOT(dml_dev, 12))(dml_dev, &btd, &kIID_IDMLBindTable_L, &bt);
                                if (rec && bt) {
                                    float din[4] = { -2.f, 2.f, 4.f, 1.f }, dout[4] = { -9.f, -9.f, -9.f, -9.f };
                                    MockD3DBufM bi = { g_mbf_vtbl, 1, (uint8_t *)din, 16 };
                                    MockD3DBufM bo = { g_mbf_vtbl, 1, (uint8_t *)dout, 16 };
                                    DML_BB_L bbi = { &bi, 0, 16 }, bbo = { &bo, 0, 16 };
                                    DML_BD_L bdi = { 1, &bbi }, bdo = { 1, &bbo };
                                    ((void (WINAPI *)(void *, uint32_t, const DML_BD_L *))SLOT(bt, 8))(bt, 1, &bdi);
                                    ((void (WINAPI *)(void *, uint32_t, const DML_BD_L *))SLOT(bt, 9))(bt, 1, &bdo);
                                    MockD3D12L cl = { g_md12_vtbl, 1 };
                                    ((void (WINAPI *)(void *, void *, void *, void *))SLOT(rec, 8))(rec, &cl, comp, bt);
                                    out_ok = (fabsf(dout[0] - 8.f) < 1e-4f && fabsf(dout[1]) < 1e-4f && fabsf(dout[2] - 7.f) < 1e-4f && fabsf(dout[3]) < 1e-4f);
                                }
                                REL(bt); REL(rec);
                            } else {
                                out_ok = (bp.RequiredDescriptorCount >= 2);
                            }
                        }
                    }
                    REL(comp);
                    sf_log_step(cfg, pool, seed, step, "dml_graph", HR_NORM(hr), 0, "cyc=%d,ok=%d", make_cycle, out_ok);
                } else {
                    sf_log_step(cfg, pool, seed, step, "dml_graph", 0, 0, "skip=1");
                }
            } else if (op == 5) {
                /* ID3D11Linker AddClipPlaneFromCBuffer OR FLG CallFunction */
                int do_flg = (int)(sf_rng_u32(&r) & 1u);
                UINT nclips = 1u + (sf_rng_u32(&r) % 5u);
                if (c->D3DLoadModule && c->D3DCreateLinker && c->D3DCreateFLG && vs_blob) {
                    HRESULT hr = E_FAIL;
                    UINT out_p = 0;
                    if (!do_flg) {
                        typedef void * (WINAPI *gbp_t)(void *);
                        typedef SIZE_T (WINAPI *gbs_t)(void *);
                        void *mod = NULL, *inst = NULL, *lnk = NULL, *linked = NULL, *lerr = NULL;
                        if (SUCCEEDED(c->D3DLoadModule(((gbp_t)SLOT(vs_blob, 3))(vs_blob), ((gbs_t)SLOT(vs_blob, 4))(vs_blob), &mod)) && mod &&
                            SUCCEEDED(((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(mod, 3))(mod, "", &inst)) && inst &&
                            SUCCEEDED(c->D3DCreateLinker(&lnk)) && lnk) {
                            ((HRESULT (WINAPI *)(void *, UINT, UINT, UINT))SLOT(inst, 3))(inst, 0, 2, 0);
                            for (UINT k = 0; k < nclips; k++)
                                ((HRESULT (WINAPI *)(void *, UINT, UINT))SLOT(lnk, 5))(lnk, 0, k);
                            hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(lnk, inst, "main", "vs_5_0", 0, &linked, &lerr);
                            if (SUCCEEDED(hr) && linked && c->D3DReflect) {
                                void *refl = NULL;
                                if (SUCCEEDED(c->D3DReflect(((gbp_t)SLOT(linked, 3))(linked), ((gbs_t)SLOT(linked, 4))(linked), &kIID_ID3D11ShaderRefl, &refl)) && refl) {
                                    D3D_SDESC_L sd; memset(&sd, 0, sizeof(sd));
                                    ((HRESULT (WINAPI *)(void *, D3D_SDESC_L *))SLOT(refl, 3))(refl, &sd);
                                    out_p = sd.OutputParameters;
                                    REL(refl);
                                }
                            }
                        }
                        REL(linked); REL(lerr); REL(lnk); REL(inst); REL(mod);
                    } else {
                        void *lm = NULL, *li = NULL, *flg = NULL, *lnk = NULL;
                        void *in_n = NULL, *out_n = NULL, *call_n = NULL, *fmi = NULL, *ferr = NULL, *linked = NULL, *lerr = NULL;
                        if (SUCCEEDED(c->D3DLoadModule(movc_lib, movc_len, &lm)) && lm &&
                            SUCCEEDED(((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(lm, 3))(lm, "ml", &li)) && li &&
                            SUCCEEDED(c->D3DCreateFLG(0, &flg)) && flg && SUCCEEDED(c->D3DCreateLinker(&lnk)) && lnk) {
                            D3D_PDESC_L ip = { "inCol", "COLOR", 3, 1, 1, 4, 2, 1, 0, 0, 0, 0 };
                            D3D_PDESC_L opd = { "outCol", "SV_Target", 3, 1, 1, 4, 0, 2, 0, 0, 0, 0 };
                            ((HRESULT (WINAPI *)(void *, const D3D_PDESC_L *, UINT, void **))SLOT(flg, 4))(flg, &ip, 1, &in_n);
                            ((HRESULT (WINAPI *)(void *, const D3D_PDESC_L *, UINT, void **))SLOT(flg, 5))(flg, &opd, 1, &out_n);
                            ((HRESULT (WINAPI *)(void *, const char *, void *, const char *, void **))SLOT(flg, 6))(flg, "ml", lm, "MovcNegZero", &call_n);
                            if (in_n && out_n && call_n) {
                                ((HRESULT (WINAPI *)(void *, void *, INT, void *, INT))SLOT(flg, 7))(flg, in_n, 0, call_n, 0);
                                ((HRESULT (WINAPI *)(void *, void *, INT, void *, INT))SLOT(flg, 7))(flg, call_n, -1, out_n, 0);
                                if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **, void **))SLOT(flg, 3))(flg, &fmi, &ferr)) && fmi) {
                                    ((HRESULT (WINAPI *)(void *, void *))SLOT(lnk, 4))(lnk, li);
                                    hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(lnk, fmi, "main", "ps_5_0", 0, &linked, &lerr);
                                    out_p = SUCCEEDED(hr) ? 1u : 0u;
                                }
                            }
                        }
                        REL(linked); REL(lerr); REL(fmi); REL(ferr);
                        REL(call_n); REL(out_n); REL(in_n); REL(lnk); REL(flg); REL(li); REL(lm);
                    }
                    sf_log_step(cfg, pool, seed, step, "d3d_link", HR_NORM(hr), 0, "flg=%d,op=%u", do_flg, out_p);
                } else {
                    sf_log_step(cfg, pool, seed, step, "d3d_link", 0, 0, "skip=1");
                }
            } else if (op == 6) {
                /* DComp SetTransformParent cycle checks + CreateSurfaceFromHwnd + Commit */
                int sub = (int)(sf_rng_u32(&r) % 3u);
                int child = (int)(sf_rng_u32(&r) % 3u);
                int par = (int)(sf_rng_u32(&r) % 4u) - 1; /* -1 = NULL */
                if (dcomp_dev && dcomp_vis[0] && dcomp_vis[1] && dcomp_vis[2]) {
                    HRESULT hr = S_OK;
                    if (sub == 0) {
                        hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(dcomp_vis[child], 9))(dcomp_vis[child], par >= 0 ? dcomp_vis[par] : NULL);
                    } else if (sub == 1 && dcomp_hw) {
                        REL(dcomp_surf);
                        hr = ((HRESULT (WINAPI *)(void *, HWND, void **))SLOT(dcomp_dev, 11))(dcomp_dev, dcomp_hw, &dcomp_surf);
                        if (SUCCEEDED(hr) && dcomp_surf)
                            hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(dcomp_vis[0], 15))(dcomp_vis[0], dcomp_surf);
                    } else {
                        hr = ((HRESULT (WINAPI *)(void *))SLOT(dcomp_dev, 3))(dcomp_dev);
                    }
                    sf_log_step(cfg, pool, seed, step, "dcomp_op", HR_NORM(hr), 0, "sub=%d", sub);
                } else {
                    sf_log_step(cfg, pool, seed, step, "dcomp_op", 0, 0, "skip=1");
                }
            } else if (op == 7) {
                /* D3DRM GenerateNormals / LookAt / Tick / Transform / Pick */
                if (c->D3DRMCreate && c->DDCreate) {
                    void *rm = NULL;
                    HRESULT hr = c->D3DRMCreate(&rm);
                    int ok_math = 0;
                    if (SUCCEEDED(hr) && rm) {
                        void *sc = NULL, *cam = NULL, *mv = NULL, *tgt = NULL, *mb = NULL;
                        typedef HRESULT (WINAPI *cf_t)(void *, void *, void **);
                        ((cf_t)SLOT(rm, 4))(rm, NULL, &sc);
                        if (sc) {
                            ((cf_t)SLOT(rm, 4))(rm, sc, &cam);
                            ((cf_t)SLOT(rm, 4))(rm, sc, &mv);
                            ((cf_t)SLOT(rm, 4))(rm, sc, &tgt);
                        }
                        if (sc && cam && mv && tgt) {
                            typedef struct { float x, y, z; } V3;
                            typedef HRESULT (WINAPI *sp_t)(void *, void *, float, float, float);
                            typedef HRESULT (WINAPI *gp_t)(void *, void *, V3 *);
                            typedef HRESULT (WINAPI *la_t)(void *, void *, void *, DWORD);
                            typedef HRESULT (WINAPI *sv_t)(void *, void *, float, float, float, BOOL);
                            ((sp_t)SLOT(mv, 61))(mv, sc, 0.f, 0.f, 0.f);
                            ((sp_t)SLOT(tgt, 61))(tgt, sc, 10.f, 0.f, 0.f);
                            ((la_t)SLOT(mv, 36))(mv, tgt, sc, 0);
                            ((sv_t)SLOT(mv, 66))(mv, sc, 2.f, -1.f, 0.f, FALSE);
                            ((HRESULT (WINAPI *)(void *, float))SLOT(rm, 34))(rm, 1.0f);
                            V3 pos = { 0, 0, 0 };
                            ((gp_t)SLOT(mv, 24))(mv, sc, &pos);
                            ok_math = (fabsf(pos.x - 2.f) < 0.05f && fabsf(pos.y + 1.f) < 0.05f);

                            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))SLOT(rm, 6))(rm, &mb)) && mb) {
                                V3 verts[3] = { { -2.f, -2.f, 0.f }, { 0.f, 2.f, 0.f }, { 2.f, -2.f, 0.f } };
                                DWORD fd[5] = { 3, 0, 1, 2, 0 };
                                ((HRESULT (WINAPI *)(void *, DWORD, V3 *, DWORD, V3 *, DWORD *, void **))SLOT(mb, 23))(mb, 3, verts, 0, NULL, fd, NULL);
                                ((HRESULT (WINAPI *)(void *))SLOT(mb, 17))(mb);
                                DWORD vc = 0, nc = 0, fsz = 0;
                                ((HRESULT (WINAPI *)(void *, DWORD *, V3 *, DWORD *, V3 *, DWORD *, DWORD *))SLOT(mb, 38))(mb, &vc, NULL, &nc, NULL, &fsz, NULL);
                                ok_math = ok_math && (nc >= 1);
                                REL(mb);
                            }
                        }
                        REL(tgt); REL(mv); REL(cam); REL(sc); REL(rm);
                    }
                    sf_log_step(cfg, pool, seed, step, "d3drm_op", HR_NORM(hr), 0, "ok=%d", ok_math);
                } else {
                    sf_log_step(cfg, pool, seed, step, "d3drm_op", 0, 0, "skip=1");
                }
            } else {
                /* D3DKMT sync signal/wait lifecycle (cached pointers) */
                LONG st = -1;
                int fv_ok = 0;
                if (c->KmtEnum2 && c->KmtClose && c->KmtCreateDev && c->KmtDestroyDev &&
                    c->KmtCreateCtx && c->KmtDestroyCtx && c->KmtCreateSync2 && c->KmtDestroySync &&
                    c->KmtSig2 && c->KmtWait2) {
                    KMT_AI_L ads[8]; memset(ads, 0, sizeof(ads));
                    KMT_EA2_L ea = { 8, ads };
                    if (c->KmtEnum2(&ea) == 0 && ea.NumAdapters > 0) {
                        KMT_CD_L cd; memset(&cd, 0, sizeof(cd)); cd.u.hAdapter = ads[0].hAdapter;
                        if (c->KmtCreateDev(&cd) == 0 && cd.hDevice) {
                            KMT_CC_L cc; memset(&cc, 0, sizeof(cc)); cc.hDevice = cd.hDevice;
                            if (c->KmtCreateCtx(&cc) == 0 && cc.hContext) {
                                KMT_CS2_L cs; memset(&cs, 0, sizeof(cs));
                                cs.hDevice = cd.hDevice; cs.Info.Type = 5; cs.Info.u.MF.InitialFenceValue = 1;
                                st = c->KmtCreateSync2(&cs);
                                if (st == 0 && cs.hSyncObject) {
                                    KMT_SIG2_L s2; memset(&s2, 0, sizeof(s2));
                                    s2.hContext = cc.hContext; s2.ObjectCount = 1;
                                    s2.ObjectHandleArray[0] = cs.hSyncObject; s2.u.FenceValue = 7;
                                    if (c->KmtSig2(&s2) == 0) {
                                        KMT_W2_L w2; memset(&w2, 0, sizeof(w2));
                                        w2.hContext = cc.hContext; w2.ObjectCount = 1;
                                        w2.ObjectHandleArray[0] = cs.hSyncObject; w2.u.Fence.FenceValue = 7;
                                        st = c->KmtWait2(&w2);
                                        if (cs.Info.u.MF.FenceValueCPUVirtualAddress)
                                            fv_ok = (*(volatile UINT64 *)cs.Info.u.MF.FenceValueCPUVirtualAddress >= 7);
                                    }
                                    UINT ds = cs.hSyncObject; c->KmtDestroySync(&ds);
                                }
                                UINT dc = cc.hContext; c->KmtDestroyCtx(&dc);
                            }
                            UINT dd = cd.hDevice; c->KmtDestroyDev(&dd);
                        }
                        for (ULONG i = 0; i < ea.NumAdapters && i < 8; i++) { UINT ca = ads[i].hAdapter; c->KmtClose(&ca); }
                    }
                }
                sf_log_step(cfg, pool, seed, step, "d3dkmt_sync", st == 0, 0, "fv=%d", fv_ok);
            }
        }

        REL(op_relu); REL(op_add); REL(dml_dev);
        REL(dcomp_surf);
        for (int i = 0; i < 3; i++) {
            if (dcomp_vis[i]) ((HRESULT (WINAPI *)(void *, void *))SLOT(dcomp_vis[i], 9))(dcomp_vis[i], NULL);
            REL(dcomp_vis[i]);
        }
        REL(dcomp_dev);
    }

    if (dcomp_hw) DestroyWindow(dcomp_hw);
    REL(vs_blob);
}

typedef struct {
    D2dDmlCtx *c;
    const uint8_t *dxbc;
    size_t dxbc_len;
    DWORD start_tick;
} D2dMtArg;

static DWORD WINAPI d2d_mt_worker(LPVOID arg) {
    D2dMtArg *a = (D2dMtArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - a->start_tick) < 100u && iter < 200) {
        iter++;
        if (a->c->fac && a->c->dev) {
            ID2D1DeviceContext *ldc = NULL;
            if (SUCCEEDED(ID2D1Device_CreateDeviceContext(a->c->dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &ldc)) && ldc) {
                ID2D1Effect *fx = NULL;
                typedef HRESULT (WINAPI *ce_t)(void *, const GUID *, ID2D1Effect **);
                if (SUCCEEDED(((ce_t)SLOT(ldc, S_DC_CREATE_EFFECT))(ldc, kNew21FX[iter % 21u], &fx)) && fx)
                    REL(fx);
                REL(ldc);
            }
        }
        if (a->c->D3DLoadModule && a->dxbc_len > 0 && (iter & 3u) == 0) {
            void *mod = NULL;
            if (SUCCEEDED(a->c->D3DLoadModule(a->dxbc, a->dxbc_len, &mod)) && mod) REL(mod);
        }
        if (a->c->DCompCreate && (iter & 7u) == 0) {
            void *dev = NULL;
            if (SUCCEEDED(a->c->DCompCreate(NULL, &kIID_DCompDev1, &dev)) && dev) {
                ((HRESULT (WINAPI *)(void *))SLOT(dev, 3))(dev);
                REL(dev);
            }
        }
    }
    CoUninitialize();
    return 0;
}

static void *WINAPI mbl_ptr(void *s) { return ((MockD3DBufM *)s)->buf; }
static SIZE_T WINAPI mbl_sz(void *s) { return ((MockD3DBufM *)s)->sz; }
static const void *const g_mbl_vtbl[5] = { (void *)mbf_qi, (void *)md12_ar, (void *)md12_rel, (void *)mbl_ptr, (void *)mbl_sz };

static void d2d_dml_stage3(sf_config_t *cfg, D2dDmlCtx *c) {
    const char *pool = "d2d_dml";
    static const char base_svg[] =
        "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
        "<defs><clipPath id='cp'><rect width='16' height='32'/></clipPath>"
        "<linearGradient id='g1' href='#g2'><stop offset='0' stop-color='#ff0000'/></linearGradient>"
        "<linearGradient id='g2' href='#g1'/></defs>"
        "<symbol id='sym' viewBox='0 0 10 10'><rect width='10' height='10' fill='url(#g1)'/></symbol>"
        "<use href='#sym' width='32' height='32' clip-path='url(#cp)'/></svg>";
    uint8_t base_dxbc[1024], base_icc[2200];
    size_t l_dxbc = build_dxbc_movc_lib(base_dxbc);
    size_t l_icc  = build_clut_icc(base_icc, sizeof(base_icc));

    /* Optional DComp serialized effect seed */
    uint8_t base_dcomp_ser[1024];
    size_t l_dcomp_ser = 0;
    if (c->DCompCreateEff && c->DCompCompileEff && c->DCompSerEff) {
        const char *hlsl = "float4 main(float4 p : SV_POSITION) : SV_TARGET { return float4(1,0,0,1); }";
        void *e = NULL, *co = NULL, *se = NULL;
        if (SUCCEEDED(c->DCompCreateEff((void *)hlsl, &e)) && e &&
            SUCCEEDED(c->DCompCompileEff(e, &co)) && co &&
            SUCCEEDED(c->DCompSerEff(co, &se)) && se) {
            SIZE_T sz = ((SIZE_T (WINAPI *)(void *))SLOT(se, 4))(se);
            const void *p = ((void * (WINAPI *)(void *))SLOT(se, 3))(se);
            if (p && sz > 0 && sz <= sizeof(base_dcomp_ser)) {
                memcpy(base_dcomp_ser, p, sz);
                l_dcomp_ser = (size_t)sz;
            }
        }
        REL(se); REL(co); REL(e);
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A030003ULL);

        /* 1. Mutated SVG with clipPath/symbol/gradient-href cycle */
        if (c->dc && c->dc5 && c->tgt) {
            uint8_t buf[512];
            size_t blen = sizeof(base_svg) - 1;
            memcpy(buf, base_svg, blen);
            size_t mlen = sf_mutate_blob(&r, buf, blen, sizeof(buf));
            IStream *st = make_mem_stream(buf, mlen);
            void *doc = NULL;
            D2D1_SIZE_F vp = { 32.f, 32.f };
            typedef HRESULT (WINAPI *csvg_t)(void *, IStream *, D2D1_SIZE_F, void **);
            HRESULT hr = st ? ((csvg_t)SLOT(c->dc5, S_DC5_CREATE_SVG))(c->dc5, st, vp, &doc) : E_FAIL;
            REL(st);
            if (SUCCEEDED(hr) && doc) {
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)c->dc);
                ((void (WINAPI *)(void *, void *))SLOT(c->dc5, S_DC5_DRAW_SVG))(c->dc5, doc);
                ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)c->dc, NULL, NULL);
                REL(doc);
            }
            sf_log_step(cfg, pool, seed, 3001u, "mut_svg", SUCCEEDED(hr) ? 1 : 0, 0, "");
        }

        /* 2. Mutated DXBC library module */
        if (c->D3DLoadModule && l_dxbc > 0) {
            uint8_t buf[1200];
            memcpy(buf, base_dxbc, l_dxbc);
            size_t mlen = sf_mutate_blob(&r, buf, l_dxbc, sizeof(buf));
            void *mod = NULL;
            HRESULT hr = c->D3DLoadModule(buf, mlen, &mod);
            REL(mod);
            sf_log_step(cfg, pool, seed, 3002u, "mut_dxbc", SUCCEEDED(hr) ? 1 : 0, 0, "");
        }

        /* 3. Mutated ICC CLUT profile -> D2D1 CreateColorContext */
        if (c->dc && l_icc > 0) {
            uint8_t buf[2300];
            memcpy(buf, base_icc, l_icc);
            size_t mlen = sf_mutate_blob(&r, buf, l_icc, sizeof(buf));
            ID2D1ColorContext *cc = NULL;
            typedef HRESULT (WINAPI *ccc_t)(void *, UINT32, const BYTE *, UINT32, ID2D1ColorContext **);
            HRESULT hr = ((ccc_t)SLOT(c->dc, S_DC_CREATE_CC))(c->dc, D2D1_COLOR_SPACE_CUSTOM, buf, (UINT32)mlen, &cc);
            REL(cc);
            sf_log_step(cfg, pool, seed, 3003u, "mut_d2d_icc", SUCCEEDED(hr) ? 1 : 0, 0, "");
        }

        /* 4. Mutated DComp serialized effect blob (always emit record for trace alignment) */
        if (c->DCompDeserEff && l_dcomp_ser > 0) {
            uint8_t buf[1100];
            memcpy(buf, base_dcomp_ser, l_dcomp_ser);
            size_t mlen = sf_mutate_blob(&r, buf, l_dcomp_ser, sizeof(buf));
            MockD3DBufM mb = { g_mbl_vtbl, 1, buf, mlen };
            void *out_b = NULL;
            HRESULT hr = c->DCompDeserEff(&mb, &out_b);
            REL(out_b);
            sf_log_step(cfg, pool, seed, 3004u, "mut_dcomp_eff", SUCCEEDED(hr) ? 1 : 0, 0, "");
        } else {
            sf_log_step(cfg, pool, seed, 3004u, "mut_dcomp_eff", 0, 0, "skip=1");
        }
    }

    /* Stage 3B: 100ms MT stress */
    D2dMtArg mt = { c, base_dxbc, l_dxbc, GetTickCount() };
    HANDLE ths[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, d2d_mt_worker, &mt, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    sf_log_step(cfg, pool, 0, 9999u, "mt_stress", 0, 0, "ok=1");
}

static void run_pool_d2d_dml(sf_config_t *cfg) {
    D2dDmlCtx ctx;
    d2d_dml_init(&ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_1)) d2d_dml_stage1(cfg, &ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_2)) d2d_dml_stage2(cfg, &ctx);
    if (sf_stage_enabled(cfg, SF_STAGE_3)) d2d_dml_stage3(cfg, &ctx);
    d2d_dml_fini(&ctx);
}

/* ============================================================================
 * Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int prc = sf_parse_args(&cfg, argc, argv);
    if (prc != 0) return prc > 0 ? 0 : 2;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "gdi_gp"))     run_pool_gdi_gp(&cfg);
    if (sf_pool_enabled(&cfg, "wic_dwrite")) run_pool_wic_dwrite(&cfg);
    if (sf_pool_enabled(&cfg, "d2d_dml"))    run_pool_d2d_dml(&cfg);

    sf_watchdog_stop(wd);
    sf_veh_end();
    CoUninitialize();

    if (cfg.failures > 0) {
        fprintf(stderr, "TEST_P8S3_FUZZ_GFX_IMG_1440 FAILED (%u failures, %llu steps)\n",
                cfg.failures, (unsigned long long)cfg.total_steps);
        return 1;
    }
    printf("TEST_P8S3_FUZZ_GFX_IMG_1440 OK (%llu steps)\n", (unsigned long long)cfg.total_steps);
    return 0;
}
