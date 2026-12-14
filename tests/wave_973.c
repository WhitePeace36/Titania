/* Wave 973 regression test (Deep Audit #8 A): GDI+ INT stride truncation on wide 1 bpp bitmaps, re-entrant
 * GdipDisposeImage from a metafile enumeration callback, the generic string formats in DrawString /
 * MeasureCharacterRanges, unprobed guest arrays and unbounded counts. The PE e_lfanew wrap at startup
 * (process.cpp run_in_other_runtime) is a run_tests.sh line: ../titania on an MZ with e_lfanew 0xFFFFFFF0. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
static void check(int cond, const char *name)
{
    if (!cond) { g_fail++; fprintf(stderr, "FAIL: %s\n", name); }
}

typedef int GpStatus;
enum { Ok = 0, InvalidParameter = 2, OutOfMemory = 3, ObjectBusy = 4 };
#define PF_1bppIndexed 0x00030101
#define PF_32bppARGB   0x0026200A
typedef struct { float X, Y; } PointF_;
typedef struct { int X, Y; } Point_;
typedef struct { float X, Y, Width, Height; } RectF_;
typedef struct { int X, Y, Width, Height; } Rect_;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } BitmapData_;
typedef struct { UINT id; ULONG length; WORD type; void *value; } PropertyItem_;
typedef struct { UINT32 ver; void *cb; BOOL nothread, nocodecs; } StartupInput_;
typedef BOOL (CALLBACK *EnumProc)(int, UINT, UINT, const BYTE *, void *);

#define API(ret, name, args) static ret (WINAPI *name) args
API(GpStatus, GdiplusStartup, (ULONG_PTR *, const StartupInput_ *, void *));
API(GpStatus, GdipCreateBitmapFromScan0, (INT, INT, INT, INT, BYTE *, void **));
API(GpStatus, GdipBitmapLockBits, (void *, const Rect_ *, UINT, INT, BitmapData_ *));
API(GpStatus, GdipInitializePalette, (UINT *, INT, INT, BOOL, void *));
API(GpStatus, GdipBitmapGetHistogram, (void *, INT, UINT, UINT *, UINT *, UINT *, UINT *));
API(GpStatus, GdipDisposeImage, (void *));
API(GpStatus, GdipGetImageGraphicsContext, (void *, void **));
API(GpStatus, GdipDeleteGraphics, (void *));
API(GpStatus, GdipDrawImageRectI, (void *, void *, INT, INT, INT, INT));
API(GpStatus, GdipCreateMetafileFromEmf, (HENHMETAFILE, BOOL, void **));
API(GpStatus, GdipEnumerateMetafileDestPoints, (void *, void *, const PointF_ *, INT, EnumProc, void *, void *));
API(GpStatus, GdipStringFormatGetGenericDefault, (void **));
API(GpStatus, GdipStringFormatGetGenericTypographic, (void **));
API(GpStatus, GdipGetGenericFontFamilySansSerif, (void **));
API(GpStatus, GdipCreateFont, (void *, float, INT, INT, void **));
API(GpStatus, GdipCreateSolidFill, (UINT, void **));
API(GpStatus, GdipDrawString, (void *, const WCHAR *, INT, void *, const RectF_ *, void *, void *));
API(GpStatus, GdipMeasureCharacterRanges, (void *, const WCHAR *, INT, void *, const RectF_ *, void *, INT, void **));
API(GpStatus, GdipDrawDriverString, (void *, const WORD *, INT, void *, void *, const PointF_ *, INT, void *));
API(GpStatus, GdipMeasureDriverString, (void *, const WORD *, INT, void *, const PointF_ *, INT, void *, RectF_ *));
API(GpStatus, GdipFillClosedCurve2, (void *, void *, const PointF_ *, INT, float, INT));
API(GpStatus, GdipSetPropertyItem, (void *, const PropertyItem_ *));
API(GpStatus, GdipCreatePen1, (UINT, float, INT, void **));
API(GpStatus, GdipSetPenCompoundArray, (void *, const float *, INT));
API(GpStatus, GdipCreateImageAttributes, (void **));
API(GpStatus, GdipSetImageAttributesRemapTable, (void *, INT, BOOL, UINT, const UINT *));
API(GpStatus, GdipCreatePathGradient, (const PointF_ *, INT, INT, void **));
API(GpStatus, GdipCreateLineBrushI, (const Point_ *, const Point_ *, UINT, UINT, INT, void **));
API(GpStatus, GdipSetLineBlend, (void *, const float *, const float *, INT));
API(GpStatus, GdipSetLinePresetBlend, (void *, const UINT *, const float *, INT));
API(GpStatus, GdipSetPenDashArray, (void *, const float *, INT));
API(GpStatus, GdipCreateStringFormat, (INT, WORD, void **));
API(GpStatus, GdipSetStringFormatTabStops, (void *, float, INT, const float *));
API(GpStatus, GdipDisposeImageAttributes, (void *));
API(GpStatus, GdipPlayMetafileRecord, (void *, int, UINT, UINT, const BYTE *));

static HMODULE g_gp;
static int load(void)
{
#define L(n) if (!(*(FARPROC *)&n = GetProcAddress(g_gp, #n))) { fprintf(stderr, "missing %s\n", #n); return 0; }
    if (!(g_gp = LoadLibraryA("gdiplus.dll"))) return 0;
    L(GdiplusStartup) L(GdipCreateBitmapFromScan0) L(GdipBitmapLockBits) L(GdipInitializePalette) L(GdipBitmapGetHistogram)
    L(GdipDisposeImage) L(GdipGetImageGraphicsContext) L(GdipDeleteGraphics) L(GdipDrawImageRectI) L(GdipCreateMetafileFromEmf)
    L(GdipEnumerateMetafileDestPoints) L(GdipStringFormatGetGenericDefault) L(GdipStringFormatGetGenericTypographic)
    L(GdipGetGenericFontFamilySansSerif) L(GdipCreateFont) L(GdipCreateSolidFill) L(GdipDrawString) L(GdipMeasureCharacterRanges)
    L(GdipDrawDriverString) L(GdipMeasureDriverString) L(GdipFillClosedCurve2) L(GdipSetPropertyItem) L(GdipCreatePen1)
    L(GdipSetPenCompoundArray) L(GdipCreateImageAttributes) L(GdipSetImageAttributesRemapTable) L(GdipCreatePathGradient)
    L(GdipCreateLineBrushI) L(GdipSetLineBlend) L(GdipSetLinePresetBlend) L(GdipSetPenDashArray) L(GdipCreateStringFormat)
    L(GdipSetStringFormatTabStops) L(GdipDisposeImageAttributes) L(GdipPlayMetafileRecord)
    return 1;
#undef L
}

/* the last bytes of a readable page followed by a PAGE_NOACCESS one */
static BYTE *g_edge;
static void *edge(size_t n) { return g_edge + 4096 - n; }

static void *g_mf, *g_ia;
static GpStatus g_inner = -1;
static BOOL CALLBACK enum_cb(int type, UINT flags, UINT size, const BYTE *data, void *user)
{
    (void)user;
    g_inner = GdipDisposeImage(g_mf);   /* the image is being enumerated: ObjectBusy, never freed under the caller */
    if (g_ia) {   /* played records, then the attributes are gone: the final draw must refuse them, not read freed memory */
        GdipPlayMetafileRecord(g_mf, type, flags, size, data);
        if (g_ia != (void *)1) { GdipDisposeImageAttributes(g_ia); g_ia = (void *)1; }
        return TRUE;
    }
    return FALSE;
}

static void test_stride(void *g)
{
    void *b = NULL;
    /* a 32 bpp row of 2^30 pixels is 4 GiB: its UINT stride wrapped to 0 and a 1-byte bitmap was handed out */
    check(GdipCreateBitmapFromScan0(0x40000000, 1, 0, PF_32bppARGB, NULL, &b) == InvalidParameter, "32bpp 2^30 wide bitmap rejected");
    check(GdipCreateBitmapFromScan0(0x40000000, 1, 4, PF_32bppARGB, (BYTE *)&b, &b) == InvalidParameter, "32bpp 2^30 wide scan0 bitmap rejected");
    /* a 1 bpp bitmap whose 24/32 bpp copy does not fit an INT stride */
    b = NULL;
    GpStatus st = GdipCreateBitmapFromScan0(0x60000000, 1, 0, PF_1bppIndexed, NULL, &b);
    check(st == Ok && b, "wide 1bpp bitmap");
    if (st != Ok) return;
    BitmapData_ d;
    memset(&d, 0, sizeof d);
    st = GdipBitmapLockBits(b, NULL, 1 /* Read */, PF_32bppARGB, &d);
    check(st == OutOfMemory, "LockBits 32bpp of wide 1bpp: OutOfMemory");
    static UINT pal[2 + 256];
    pal[0] = 0; pal[1] = 256;
    check(GdipInitializePalette(pal, 1 /* Optimal */, 16, FALSE, b) == OutOfMemory, "InitializePalette optimal of wide 1bpp: OutOfMemory");
    static UINT c0[256], c1[256], c2[256], c3[256];
    check(GdipBitmapGetHistogram(b, 0 /* ARGB */, 256, c0, c1, c2, c3) == OutOfMemory, "Histogram of wide 1bpp: OutOfMemory");
    check(GdipDrawImageRectI(g, b, 0, 0, 8, 8) == OutOfMemory, "DrawImage of wide 1bpp: OutOfMemory");
    check(GdipDisposeImage(b) == Ok, "dispose wide 1bpp");
}

static void test_metafile(void *g)
{
    HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    check(dc != NULL, "CreateEnhMetaFile");
    if (!dc) return;
    Rectangle(dc, 1, 1, 20, 20);
    HENHMETAFILE emf = CloseEnhMetaFile(dc);
    check(GdipCreateMetafileFromEmf(emf, TRUE, &g_mf) == Ok && g_mf, "metafile from EMF");
    if (!g_mf) return;
    PointF_ dst[3] = { { 0, 0 }, { 16, 0 }, { 0, 16 } };
    GdipEnumerateMetafileDestPoints(g, g_mf, dst, 3, enum_cb, NULL, NULL);
    check(g_inner == ObjectBusy, "DisposeImage inside the enumeration callback: ObjectBusy");
    g_inner = -1;
    check(GdipCreateImageAttributes(&g_ia) == Ok, "enumeration attributes");
    check(GdipEnumerateMetafileDestPoints(g, g_mf, dst, 3, enum_cb, NULL, g_ia) == InvalidParameter, "enumeration draw with attributes disposed by the callback: InvalidParameter");
    check(g_inner == ObjectBusy, "DisposeImage inside the enumeration callback: ObjectBusy");
    check(GdipDisposeImage(g_mf) == Ok, "DisposeImage after the enumeration");
}

static void test_strings(void *g, void *font, void *brush)
{
    void *fd = NULL, *ft = NULL;
    check(GdipStringFormatGetGenericDefault(&fd) == Ok && fd, "GenericDefault");
    check(GdipStringFormatGetGenericTypographic(&ft) == Ok && ft, "GenericTypographic");
    RectF_ r = { 0, 0, 64, 64 };
    check(GdipDrawString(g, L"Hi", 2, font, &r, fd, brush) == Ok, "DrawString with GenericDefault");
    check(GdipDrawString(g, L"Hi", 2, font, &r, ft, brush) == Ok, "DrawString with GenericTypographic");
    void *regions[1] = { NULL };
    check(GdipMeasureCharacterRanges(g, L"Hi", 2, font, &r, fd, 0, regions) == Ok, "MeasureCharacterRanges with GenericDefault");
    check(GdipMeasureCharacterRanges(g, L"Hi", 2, font, &r, ft, 0, regions) == Ok, "MeasureCharacterRanges with GenericTypographic");
}

static void test_probes(void *g, void *font, void *brush)
{
    static const WORD text[4] = { 'a', 'b', 'c', 0 };
    PointF_ *one = edge(sizeof(PointF_));   /* one readable position, the second faults */
    one->X = 1; one->Y = 10;
    check(GdipDrawDriverString(g, text, 3, font, brush, one, 1, NULL) == InvalidParameter, "DrawDriverString: short positions");
    check(GdipDrawDriverString(g, text, 3, font, brush, one, 1 | 4, NULL) == Ok, "DrawDriverString: RealizedAdvance reads one position");
    RectF_ box;
    check(GdipMeasureDriverString(g, text, 3, font, one, 1, NULL, &box) == InvalidParameter, "MeasureDriverString: short positions");
    check(GdipMeasureDriverString(g, text, 3, font, one, 1 | 4, NULL, &box) == Ok, "MeasureDriverString: RealizedAdvance");
    check(GdipMeasureDriverString(g, text, 0, font, (PointF_ *)(g_edge + 4096), 1, NULL, &box) == Ok && box.Width == 0, "MeasureDriverString: n 0 reads no position");
    check(GdipMeasureDriverString(g, text, 0x7fffffff, font, one, 1, NULL, &box) == InvalidParameter, "MeasureDriverString: huge n");
    check(GdipFillClosedCurve2(g, brush, one, 5, 0.5f, 0) == InvalidParameter, "FillClosedCurve2: short points");
    check(GdipFillClosedCurve2(g, brush, one, 0x7fffffff, 0.5f, 0) == InvalidParameter, "FillClosedCurve2: huge n");

    void *b = NULL;
    check(GdipCreateBitmapFromScan0(4, 4, 0, PF_32bppARGB, NULL, &b) == Ok, "small bitmap");
    PropertyItem_ it = { 0x10e, 16, 1, edge(4) };
    check(GdipSetPropertyItem(b, &it) == InvalidParameter, "SetPropertyItem: short value");
    it.length = 0xffffffffu; it.value = (void *)text;
    check(GdipSetPropertyItem(b, &it) == OutOfMemory, "SetPropertyItem: huge length");
    check(GdipSetPropertyItem(b, (PropertyItem_ *)(g_edge + 4096)) == InvalidParameter, "SetPropertyItem: unreadable item");
    it.length = 4; it.value = (void *)text;
    check(GdipSetPropertyItem(b, &it) == Ok, "SetPropertyItem: valid");
    GdipDisposeImage(b);

    void *pen = NULL;
    check(GdipCreatePen1(0xff000000u, 1, 2, &pen) == Ok, "pen");
    float *f2 = edge(2 * sizeof(float));
    f2[0] = 0; f2[1] = 1;
    check(GdipSetPenCompoundArray(pen, f2, 4) == InvalidParameter, "SetPenCompoundArray: short array");
    check(GdipSetPenCompoundArray(pen, f2, 0x40000000) == OutOfMemory, "SetPenCompoundArray: huge n");
    check(GdipSetPenCompoundArray(pen, f2, 2) == Ok, "SetPenCompoundArray: valid");
    f2[0] = 1; f2[1] = 2;
    check(GdipSetPenDashArray(pen, f2, 4) == InvalidParameter, "SetPenDashArray: short array");
    check(GdipSetPenDashArray(pen, f2, 0x7fffffff) == OutOfMemory, "SetPenDashArray: huge n");
    check(GdipSetPenDashArray(pen, f2, 2) == Ok, "SetPenDashArray: valid");
    void *sf = NULL;
    check(GdipCreateStringFormat(0, 0, &sf) == Ok, "string format");
    check(GdipSetStringFormatTabStops(sf, 0, 4, f2) == InvalidParameter, "SetStringFormatTabStops: short array");
    check(GdipSetStringFormatTabStops(sf, 0, 0x7fffffff, f2) == OutOfMemory, "SetStringFormatTabStops: huge n");
    check(GdipSetStringFormatTabStops(sf, 0, 2, f2) == Ok, "SetStringFormatTabStops: valid");
    f2[0] = 0; f2[1] = 1;

    void *ia = NULL;
    check(GdipCreateImageAttributes(&ia) == Ok, "image attributes");
    UINT *map = edge(2 * sizeof(UINT));
    map[0] = 0xff000000u; map[1] = 0xffffffffu;
    check(GdipSetImageAttributesRemapTable(ia, 0, TRUE, 2, map) == InvalidParameter, "RemapTable: short map");
    check(GdipSetImageAttributesRemapTable(ia, 0, TRUE, 0x40000000, map) == OutOfMemory, "RemapTable: huge n");
    check(GdipSetImageAttributesRemapTable(ia, 0, TRUE, 1, map) == Ok, "RemapTable: valid");

    void *pg = NULL;
    check(GdipCreatePathGradient(one, 3, 0, &pg) == InvalidParameter, "CreatePathGradient: short points");
    check(GdipCreatePathGradient(one, 0x7fffffff, 0, &pg) == OutOfMemory, "CreatePathGradient: huge n");
    Point_ p1 = { 0, 0 }, p2 = { 10, 10 };
    void *lb = NULL;
    check(GdipCreateLineBrushI(&p1, &p2, 0xff000000u, 0xffffffffu, 0, &lb) == Ok, "line brush");
    check(GdipSetLineBlend(lb, f2, f2, 3) == InvalidParameter, "SetLineBlend: short arrays");
    check(GdipSetLineBlend(lb, f2, f2, 0x40000000) == OutOfMemory, "SetLineBlend: huge n");
    check(GdipSetLinePresetBlend(lb, map, f2, 3) == InvalidParameter, "SetLinePresetBlend: short arrays");
}

int main(void)
{
    if (!load()) { printf("WAVE_973 FAIL (gdiplus exports)\n"); return 1; }
    ULONG_PTR tok;
    StartupInput_ in = { 1, NULL, FALSE, FALSE };
    if (GdiplusStartup(&tok, &in, NULL) != Ok) { printf("WAVE_973 FAIL (startup)\n"); return 1; }
    g_edge = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    check(g_edge && VirtualProtect(g_edge + 4096, 4096, PAGE_NOACCESS, &old), "guard page");

    void *bmp = NULL, *g = NULL, *fam = NULL, *font = NULL, *brush = NULL;
    check(GdipCreateBitmapFromScan0(64, 64, 0, PF_32bppARGB, NULL, &bmp) == Ok, "target bitmap");
    check(GdipGetImageGraphicsContext(bmp, &g) == Ok, "graphics");
    check(GdipGetGenericFontFamilySansSerif(&fam) == Ok, "font family");
    check(GdipCreateFont(fam, 12, 0, 2 /* UnitPixel */, &font) == Ok, "font");
    check(GdipCreateSolidFill(0xff000000u, &brush) == Ok, "brush");

    test_stride(g);
    test_metafile(g);
    test_strings(g, font, brush);
    test_probes(g, font, brush);

    GdipDeleteGraphics(g);
    GdipDisposeImage(bmp);
    if (g_fail) { printf("WAVE_973 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_973 OK\n");
    return 0;
}
