/*
 * GDI+ metafiles (WMF, EMF, and EMF+) on Titania's GDI EMF engine (src/metafile.cpp).
 *
 * EmfTypeEmfPlusOnly / EmfTypeEmfPlusDual record genuine MS-EMFPLUS records wrapped in EMR_GDICOMMENT("EMF+")
 * records directly onto the recording HENHMETAFILE DC (with Win11-matching object slots, flags, and downlevel
 * GDI brackets). GdipGetDC hands back the recording EMF DC directly so GDI calls record verbatim into the EMF.
 *
 * Enumeration unpacks EMR_GDICOMMENT("EMF+") streams into individual EMF+ records (skipping downlevel GDI
 * records outside EmfPlusGetDC brackets for EMF+ metafiles). Playback executes EMF+ records directly onto
 * the destination GpGraphics (via dc_xform mapping metafile pixels -> destination parallelogram) and flushes
 * any interleaved GDI EMF records via PlayEnhMetaFile.
 */
#include "gdiplus_draw.h"
#include "istream.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <string>
#include <string.h>

using namespace gp;

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
struct RECTL_ { LONG left, top, right, bottom; };
struct METAFILEPICT_ { LONG mm, xExt, yExt; HANDLE hMF; };
#pragma pack(push, 2)
struct WmfPlaceable_ { UINT Key; short Hmf; short Left, Top, Right, Bottom; short Inch; UINT Reserved; short Checksum; };
struct METAHEADER_ { WORD mtType, mtHeaderSize, mtVersion; DWORD mtSize; WORD mtNoObjects; DWORD mtMaxRecord; WORD mtNoParameters; };
#pragma pack(pop)
static_assert(sizeof(WmfPlaceable_) == 22 && sizeof(METAHEADER_) == 18);
struct MetafileHeader_ {
    UINT Type, Size, Version, EmfPlusFlags;
    REAL DpiX, DpiY;
    INT X, Y, Width, Height;
    union { METAHEADER_ Wmf; BYTE Emf[88]; } u;
    INT EmfPlusHeaderSize, LogicalDpiX, LogicalDpiY;
};
static_assert(sizeof(MetafileHeader_) == 140);
struct BIH_ { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };
struct XFORM_ { float eM11, eM12, eM21, eM22, eDx, eDy; };
struct LOGBRUSH_ { UINT lbStyle; DWORD lbColor; ULONG_PTR lbHatch; };
struct POINT_ { LONG x, y; };

enum { MetafileTypeWmf = 1, MetafileTypeWmfPlaceable, MetafileTypeEmf, MetafileTypeEmfPlusOnly, MetafileTypeEmfPlusDual };
enum { EmfTypeEmfOnly = 3, EmfTypeEmfPlusOnly, EmfTypeEmfPlusDual };
enum { FramePixel = 2, FramePoint, FrameInch, FrameDocument, FrameMillimeter, FrameGdi };
enum {
    EmfPlusHeader = 0x4001, EmfPlusEndOfFile = 0x4002, EmfPlusComment = 0x4003, EmfPlusGetDC = 0x4004,
    EmfPlusObject = 0x4008, EmfPlusClear = 0x4009, EmfPlusFillRects = 0x400A, EmfPlusDrawRects = 0x400B,
    EmfPlusFillPolygon = 0x400C, EmfPlusDrawLines = 0x400D, EmfPlusFillEllipse = 0x400E, EmfPlusDrawEllipse = 0x400F,
    EmfPlusFillPie = 0x4010, EmfPlusDrawPie = 0x4011, EmfPlusDrawArc = 0x4012, EmfPlusFillRegion = 0x4013,
    EmfPlusFillPath = 0x4014, EmfPlusDrawPath = 0x4015,
    EmfPlusDrawImage = 0x401A, EmfPlusDrawImagePoints = 0x401B, EmfPlusDrawString = 0x401C,
    EmfPlusSetRenderingOrigin = 0x401D, EmfPlusSetAntiAliasMode = 0x401E, EmfPlusSetTextRenderingHint = 0x401F,
    EmfPlusSetTextContrast = 0x4020, EmfPlusSetInterpolationMode = 0x4021, EmfPlusSetPixelOffsetMode = 0x4022,
    EmfPlusSetCompositingMode = 0x4023, EmfPlusSetCompositingQuality = 0x4024,
    EmfPlusSave = 0x4025, EmfPlusRestore = 0x4026, EmfPlusBeginContainer = 0x4027,
    EmfPlusBeginContainerNoParams = 0x4028, EmfPlusEndContainer = 0x4029,
    EmfPlusSetWorldTransform = 0x402A, EmfPlusResetWorldTransform = 0x402B,
    EmfPlusMultiplyWorldTransform = 0x402C, EmfPlusTranslateWorldTransform = 0x402D,
    EmfPlusScaleWorldTransform = 0x402E, EmfPlusRotateWorldTransform = 0x402F,
    EmfPlusSetPageTransform = 0x4030, EmfPlusResetClip = 0x4031, EmfPlusSetClipRect = 0x4032,
    EmfPlusSetClipPath = 0x4033, EmfPlusSetClipRegion = 0x4034, EmfPlusOffsetClip = 0x4035,
    EmfPlusDrawDriverString = 0x4036
};
enum { ObjInvalid = 0, ObjBrush = 1, ObjPen = 2, ObjPath = 3, ObjRegion = 4, ObjImage = 5, ObjFont = 6, ObjStringFormat = 7, ObjImageAttributes = 8, ObjCustomLineCap = 9 };
constexpr uint32_t kEmfPlusVer = 0xdbc01002u;

struct Gdi {
    UINT (WINAPI *GetEnhMetaFileHeader)(HANDLE, UINT, void *);
    UINT (WINAPI *GetEnhMetaFileBits)(HANDLE, UINT, BYTE *);
    HANDLE (WINAPI *SetEnhMetaFileBits)(UINT, const BYTE *);
    BOOL (WINAPI *DeleteEnhMetaFile)(HANDLE);
    HANDLE (WINAPI *CopyEnhMetaFileW)(HANDLE, const WCHAR *);
    HANDLE (WINAPI *GetEnhMetaFileW)(const WCHAR *);
    BOOL (WINAPI *PlayEnhMetaFile)(HDC, HANDLE, const RECTL_ *);
    UINT (WINAPI *GetMetaFileBitsEx)(HANDLE, UINT, void *);
    HANDLE (WINAPI *SetWinMetaFileBits)(UINT, const BYTE *, HDC, const METAFILEPICT_ *);
    UINT (WINAPI *GetWinMetaFileBits)(HANDLE, UINT, BYTE *, INT, HDC);
    BOOL (WINAPI *DeleteMetaFile)(HANDLE);
    HANDLE (WINAPI *GetMetaFileW)(const WCHAR *);
    HDC (WINAPI *CreateEnhMetaFileW)(HDC, const WCHAR *, const RECTL_ *, const WCHAR *);
    HANDLE (WINAPI *CloseEnhMetaFile)(HDC);
    BOOL (WINAPI *GdiComment)(HDC, UINT, const BYTE *);
    int (WINAPI *SaveDC)(HDC);
    BOOL (WINAPI *RestoreDC)(HDC, int);
    int (WINAPI *SetICMMode)(HDC, int);
    BOOL (WINAPI *PatBlt)(HDC, int, int, int, int, DWORD);
    BOOL (WINAPI *SetMiterLimit)(HDC, float, float *);
    int (WINAPI *SetGraphicsMode)(HDC, int);
    BOOL (WINAPI *ModifyWorldTransform)(HDC, const XFORM_ *, DWORD);
    HANDLE (WINAPI *ExtCreatePen)(DWORD, DWORD, const LOGBRUSH_ *, DWORD, const DWORD *);
    HANDLE (WINAPI *CreateSolidBrush)(DWORD);
    HANDLE (WINAPI *GetStockObject)(int);
    BOOL (WINAPI *Polyline)(HDC, const POINT_ *, int);
    int (WINAPI *StretchDIBits)(HDC, int, int, int, int, int, int, int, int, const void *, const BIH_ *, UINT, DWORD);
    int (WINAPI *GetDeviceCaps)(HDC, int);
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    BOOL (WINAPI *DeleteDC)(HDC);
    HANDLE (WINAPI *CreateDIBSection)(HDC, const BIH_ *, UINT, void **, HANDLE, DWORD);
    HANDLE (WINAPI *SelectObject)(HDC, HANDLE);
    BOOL (WINAPI *DeleteObject)(HANDLE);
    HANDLE (WINAPI *CreateFileW)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    BOOL (WINAPI *ReadFile)(HANDLE, void *, DWORD, DWORD *, void *);
    BOOL (WINAPI *WriteFile)(HANDLE, const void *, DWORD, DWORD *, void *);
    BOOL (WINAPI *GetFileSizeEx)(HANDLE, int64_t *);
    BOOL (WINAPI *CloseHandle)(HANDLE);
};
Gdi load_gdi()
{
    Gdi G;
#define L(dll, n) G.n = (decltype(G.n))gp_api(dll, #n)
    L("gdi32", GetEnhMetaFileHeader); L("gdi32", GetEnhMetaFileBits); L("gdi32", SetEnhMetaFileBits); L("gdi32", DeleteEnhMetaFile);
    L("gdi32", CopyEnhMetaFileW); L("gdi32", GetEnhMetaFileW); L("gdi32", PlayEnhMetaFile); L("gdi32", GetMetaFileBitsEx);
    L("gdi32", SetWinMetaFileBits); L("gdi32", GetWinMetaFileBits); L("gdi32", DeleteMetaFile); L("gdi32", GetMetaFileW);
    L("gdi32", CreateEnhMetaFileW); L("gdi32", CloseEnhMetaFile); L("gdi32", GdiComment);
    L("gdi32", SaveDC); L("gdi32", RestoreDC); L("gdi32", SetICMMode); L("gdi32", PatBlt);
    L("gdi32", SetMiterLimit); L("gdi32", SetGraphicsMode); L("gdi32", ModifyWorldTransform); L("gdi32", ExtCreatePen); L("gdi32", CreateSolidBrush); L("gdi32", GetStockObject); L("gdi32", Polyline);
    L("gdi32", StretchDIBits); L("gdi32", GetDeviceCaps); L("gdi32", CreateCompatibleDC); L("gdi32", DeleteDC);
    L("gdi32", CreateDIBSection); L("gdi32", SelectObject); L("gdi32", DeleteObject);
    L("kernel32", CreateFileW); L("kernel32", ReadFile); L("kernel32", WriteFile);
    L("kernel32", GetFileSizeEx); L("kernel32", CloseHandle);
#undef L
    return G;
}
static Gdi g_gdi_storage;
static const Gdi *g_gdi_ptr = nullptr;
static pthread_once_t g_gdi_once = PTHREAD_ONCE_INIT;
static void gdi_init_once()
{
    g_gdi_storage = load_gdi();
    __atomic_store_n(&g_gdi_ptr, &g_gdi_storage, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const Gdi *gdi_slow()
{
    pthread_once(&g_gdi_once, gdi_init_once);
    return __atomic_load_n(&g_gdi_ptr, __ATOMIC_ACQUIRE);
}
static inline const Gdi &gdi()
{
    const Gdi *p = __atomic_load_n(&g_gdi_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *gdi_slow();
}

/* GDI+ drawing exports used during EMF+ playback */
struct GpApi {
    GpStatus (WINAPI *GraphicsClear)(GpGraphics *, ARGB);
    GpStatus (WINAPI *FillRectangles)(GpGraphics *, GpBrush *, const GpRectF *, INT);
    GpStatus (WINAPI *DrawRectangles)(GpGraphics *, GpPen *, const GpRectF *, INT);
    GpStatus (WINAPI *FillEllipse)(GpGraphics *, GpBrush *, REAL, REAL, REAL, REAL);
    GpStatus (WINAPI *DrawEllipse)(GpGraphics *, GpPen *, REAL, REAL, REAL, REAL);
    GpStatus (WINAPI *DrawLines)(GpGraphics *, GpPen *, const GpPointF *, INT);
    GpStatus (WINAPI *FillPath)(GpGraphics *, GpBrush *, GpPath *);
    GpStatus (WINAPI *DrawPath)(GpGraphics *, GpPen *, GpPath *);
    GpStatus (WINAPI *FillRegion)(GpGraphics *, GpBrush *, GpRegion *);
    GpStatus (WINAPI *DrawImagePointsRect)(GpGraphics *, GpImage *, const GpPointF *, INT, REAL, REAL, REAL, REAL, INT, const GpImageAttributes *, void *, void *);
    GpStatus (WINAPI *DrawDriverString)(GpGraphics *, const WORD *, INT, const GpFont *, const GpBrush *, const GpPointF *, INT, const GpMatrix *);
    GpStatus (WINAPI *SaveGraphics)(GpGraphics *, UINT *);
    GpStatus (WINAPI *RestoreGraphics)(GpGraphics *, UINT);
    GpStatus (WINAPI *BeginContainer2)(GpGraphics *, UINT *);
    GpStatus (WINAPI *BeginContainer)(GpGraphics *, const GpRectF *, const GpRectF *, INT, UINT *);
    GpStatus (WINAPI *EndContainer)(GpGraphics *, UINT);
    GpStatus (WINAPI *SetWorldTransform)(GpGraphics *, const GpMatrix *);
    GpStatus (WINAPI *ResetWorldTransform)(GpGraphics *);
    GpStatus (WINAPI *MultiplyWorldTransform)(GpGraphics *, const GpMatrix *, INT);
    GpStatus (WINAPI *TranslateWorldTransform)(GpGraphics *, REAL, REAL, INT);
    GpStatus (WINAPI *ScaleWorldTransform)(GpGraphics *, REAL, REAL, INT);
    GpStatus (WINAPI *RotateWorldTransform)(GpGraphics *, REAL, INT);
    GpStatus (WINAPI *SetPageUnit)(GpGraphics *, INT);
    GpStatus (WINAPI *SetPageScale)(GpGraphics *, REAL);
    GpStatus (WINAPI *ResetClip)(GpGraphics *);
    GpStatus (WINAPI *SetClipRect)(GpGraphics *, REAL, REAL, REAL, REAL, INT);
    GpStatus (WINAPI *SetClipPath)(GpGraphics *, GpPath *, INT);
    GpStatus (WINAPI *SetClipRegion)(GpGraphics *, GpRegion *, INT);
    GpStatus (WINAPI *TranslateClip)(GpGraphics *, REAL, REAL);
    GpStatus (WINAPI *SetRenderingOrigin)(GpGraphics *, INT, INT);
    GpStatus (WINAPI *SetSmoothingMode)(GpGraphics *, INT);
    GpStatus (WINAPI *SetTextRenderingHint)(GpGraphics *, INT);
    GpStatus (WINAPI *SetTextContrast)(GpGraphics *, UINT);
    GpStatus (WINAPI *SetInterpolationMode)(GpGraphics *, INT);
    GpStatus (WINAPI *SetPixelOffsetMode)(GpGraphics *, INT);
    GpStatus (WINAPI *SetCompositingMode)(GpGraphics *, INT);
    GpStatus (WINAPI *SetCompositingQuality)(GpGraphics *, INT);
    GpStatus (WINAPI *DisposeImage)(GpImage *);
    GpStatus (WINAPI *CreateFontFamilyFromName)(const WCHAR *, void *, GpFontFamily **);
    GpStatus (WINAPI *GetGenericFontFamilySansSerif)(GpFontFamily **);
    GpStatus (WINAPI *DeleteFontFamily)(GpFontFamily *);
    GpStatus (WINAPI *CreateFont)(const GpFontFamily *, REAL, INT, INT, GpFont **);
    GpStatus (WINAPI *DeleteFont)(GpFont *);
};
GpApi load_gp()
{
    GpApi A;
#define P(n) A.n = (decltype(A.n))gp_api("gdiplus", "Gdip" #n)
    P(GraphicsClear); P(FillRectangles); P(DrawRectangles); P(FillEllipse); P(DrawEllipse); P(DrawLines);
    P(FillPath); P(DrawPath); P(FillRegion); P(DrawImagePointsRect); P(DrawDriverString);
    P(SaveGraphics); P(RestoreGraphics); P(BeginContainer2); P(BeginContainer); P(EndContainer);
    P(SetWorldTransform); P(ResetWorldTransform); P(MultiplyWorldTransform); P(TranslateWorldTransform);
    P(ScaleWorldTransform); P(RotateWorldTransform); P(SetPageUnit); P(SetPageScale);
    P(ResetClip); P(SetClipRect); P(SetClipPath); P(SetClipRegion); P(TranslateClip);
    P(SetRenderingOrigin); P(SetSmoothingMode); P(SetTextRenderingHint); P(SetTextContrast);
    P(SetInterpolationMode); P(SetPixelOffsetMode); P(SetCompositingMode); P(SetCompositingQuality);
    P(DisposeImage); P(CreateFontFamilyFromName); P(GetGenericFontFamilySansSerif); P(DeleteFontFamily);
    P(CreateFont); P(DeleteFont);
#undef P
    return A;
}
static GpApi g_gpa_storage;
static const GpApi *g_gpa_ptr = nullptr;
static pthread_once_t g_gpa_once = PTHREAD_ONCE_INIT;
static void gpa_init_once()
{
    g_gpa_storage = load_gp();
    __atomic_store_n(&g_gpa_ptr, &g_gpa_storage, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const GpApi *gpa_slow()
{
    pthread_once(&g_gpa_once, gpa_init_once);
    return __atomic_load_n(&g_gpa_ptr, __ATOMIC_ACQUIRE);
}
static inline const GpApi &gpa()
{
    const GpApi *p = __atomic_load_n(&g_gpa_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *gpa_slow();
}

/* little-endian byte buffer writer/reader (unaligned-safe) */
struct Buf {
    std::vector<BYTE> v;
    void u16(uint16_t x) { size_t n = v.size(); v.resize(n + 2); tt_wr16_le(&v[n], x); }
    void i16(int16_t x) { u16((uint16_t)x); }
    void u32(uint32_t x) { size_t n = v.size(); v.resize(n + 4); tt_wr32_le(&v[n], x); }
    void i32(int32_t x) { u32((uint32_t)x); }
    void f32(REAL x) { uint32_t b = 0; memcpy(&b, &x, 4); u32(b); }
    void bytes(const void *p, size_t n) { if (n) { const BYTE *q = (const BYTE *)p; v.insert(v.end(), q, q + n); } }
    void pad4() { while (v.size() & 3) v.push_back(0); }
};
struct Rd {
    const BYTE *p; size_t n, o = 0;
    bool ok(size_t k) const { return k <= n && o <= n - k; }
    bool u16(uint16_t &x) { if (!ok(2)) return false; x = tt_rd16_le(p + o); o += 2; return true; }
    bool i16(int16_t &x) { uint16_t v; if (!u16(v)) return false; x = (int16_t)v; return true; }
    bool u32(uint32_t &x) { if (!ok(4)) return false; x = tt_rd32_le(p + o); o += 4; return true; }
    bool i32(int32_t &x) { uint32_t v; if (!u32(v)) return false; x = (int32_t)v; return true; }
    bool f32(REAL &x) { uint32_t v; if (!u32(v)) return false; memcpy(&x, &v, 4); return true; }
    bool bytes(void *d, size_t k) { if (!ok(k)) return false; if (k) memcpy(d, p + o, k); o += k; return true; }
    bool skip(size_t k) { if (!ok(k)) return false; o += k; return true; }
};

struct HeapBytes {
    BYTE *p = nullptr;
    explicit HeapBytes(size_t n) : p(n ? (BYTE *)malloc(n) : nullptr) {}
    ~HeapBytes() { free(p); }
    HeapBytes(const HeapBytes &) = delete;
    HeapBytes &operator=(const HeapBytes &) = delete;
};

template <typename T>
static bool try_resize_vec(std::vector<T> &v, size_t n)
{
    if (n > v.max_size()) return false;
    size_t bytes = 0;
    if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
    std::vector<T>().swap(v);
    if (n) {
        if (!tt::try_alloc_probe(bytes)) return false;
        v.reserve(n);
        v.resize(n);
    }
    return true;
}

struct PlayObj {
    int type = ObjInvalid;
    GpBrush brush;
    GpPen pen;
    GpPath path;
    GpRegion rgn;
    GpImage *img = nullptr;
    GpFont *font = nullptr;
    GpImageAttributes attr;
    void clear()
    {
        switch (type) {
        case ObjBrush: gp_obj_unreg(&brush, GP_KIND_BRUSH); break;
        case ObjPen: gp_obj_unreg(&pen, GP_KIND_PEN); break;
        case ObjPath: gp_obj_unreg(&path, GP_KIND_PATH); break;
        case ObjRegion: gp_obj_unreg(&rgn, GP_KIND_REGION); break;
        case ObjImageAttributes: gp_obj_unreg(&attr, GP_KIND_IMGATTR); break;
        default: break;
        }
        if (img) { gpa().DisposeImage(img); img = nullptr; }
        if (font) { gpa().DeleteFont(font); font = nullptr; }
        type = ObjInvalid;
    }
    ~PlayObj() { clear(); }
};

struct PlayCtx {
    GpGraphics *g = nullptr;
    GpPointF dst[3]{};
    GpRectF src{};
    INT src_unit = UnitPixel;
    const GpImageAttributes *ia = nullptr;
    const BYTE *emf_bits = nullptr;
    size_t emf_hsize = 0;
    bool active = false;
    bool emfp_started = false;
    GpState saved_st;
    std::vector<GpGraphics::Saved> saved_stack;
    GpMatrix saved_dc_xform;
    REAL saved_dpix = 96, saved_dpiy = 96;
    GpMatrix meta_to_dev;
    RTree dst_clip;
    PlayObj objs[64];
    std::vector<std::pair<UINT, UINT>> state_map;   /* recorded StackIndex -> live token */
    void clear_objs() { for (auto &o : objs) o.clear(); state_map.clear(); }
};
}

struct GpMeta {
    HANDLE emf = nullptr;
    UINT mtype = MetafileTypeEmf;
    MetafileHeader_ hdr{};
    bool recording = false;
    INT emf_type = EmfTypeEmfOnly;
    bool have_frame = false;
    bool has_auto_bounds = false;
    GpRectF auto_bounds{};
    UINT next_obj_id = 0;
    HDC rec_dc = nullptr;
    REAL rec_dpix = 96, rec_dpiy = 96;
    RECTL_ frame{};               /* 0.01 mm */
    IStream_ *stream = nullptr;
    UINT dl_limit = 96;
    /* enumeration / playback */
    bool enumerating = false;
    uintptr_t enum_owner = 0;
    BYTE *played = nullptr;
    size_t played_size = 0, played_cap = 0;
    UINT played_n = 0;
    PlayCtx play;
    GpMeta() = default;
    GpMeta(const GpMeta &) = delete;
    GpMeta &operator=(const GpMeta &) = delete;
    ~GpMeta() { free(played); }
};

namespace {
GpMeta *meta_of(GpImage *img) { return img && img->type == ImageTypeMetafile ? ((GpBitmap *)img)->meta : nullptr; }
INT round_i(double v) { return to_int(floor(v + 0.5)); }
LONG clamp_round_long(double v)
{
    if (isnan(v)) return 0;
    if (v <= -2147483648.0) return INT_MIN;
    if (v >= 2147483647.0) return INT_MAX;
    return (LONG)llround(v);
}

bool fits_i16(REAL v) { return isfinite(v) && v >= -32768.0f && v <= 32767.0f && v == (REAL)(int16_t)v; }
bool rect_fits_i16(const GpRectF &r) { return fits_i16(r.X) && fits_i16(r.Y) && fits_i16(r.Width) && fits_i16(r.Height); }

void grow_auto_bounds(GpMeta *m, GpGraphics *g, REAL x0, REAL y0, REAL x1, REAL y1)
{
    if (!m || m->have_frame) return;
    GpMatrix dm = device_matrix(g);
    GpPointF c[4] = { xf(dm, x0, y0), xf(dm, x1, y0), xf(dm, x0, y1), xf(dm, x1, y1) };
    REAL lx = c[0].X, rx = c[0].X, ty = c[0].Y, by = c[0].Y;
    for (int i = 1; i < 4; i++) {
        lx = std::min(lx, c[i].X); rx = std::max(rx, c[i].X);
        ty = std::min(ty, c[i].Y); by = std::max(by, c[i].Y);
    }
    if (!m->has_auto_bounds) {
        m->auto_bounds = { lx, ty, rx - lx, by - ty };
        m->has_auto_bounds = true;
    } else {
        REAL ax0 = std::min(m->auto_bounds.X, lx), ay0 = std::min(m->auto_bounds.Y, ty);
        REAL ax1 = std::max(m->auto_bounds.X + m->auto_bounds.Width, rx);
        REAL ay1 = std::max(m->auto_bounds.Y + m->auto_bounds.Height, by);
        m->auto_bounds = { ax0, ay0, ax1 - ax0, ay1 - ay0 };
    }
}

/* emit one MS-EMFPLUS record wrapped in EMR_GDICOMMENT("EMF+") */
bool emit_ep(GpMeta *m, WORD type, WORD flags, const void *data, UINT data_size)
{
    if (!m || !m->rec_dc || data_size > 0xFFFFFFECu) return false;
    UINT padded = (data_size + 3u) & ~3u;
    size_t total = 16u + (size_t)padded;
    BYTE stack_buf[256];
    BYTE *cmt = total <= sizeof(stack_buf) ? stack_buf : (BYTE *)malloc(total);
    if (!cmt) return false;
    memcpy(cmt, "EMF+", 4);
    tt_wr16_le(cmt + 4, type);
    tt_wr16_le(cmt + 6, flags);
    tt_wr32_le(cmt + 8, 12u + padded);
    tt_wr32_le(cmt + 12, padded);
    if (data && data_size) memcpy(cmt + 16, data, data_size);
    if (padded > data_size) memset(cmt + 16 + data_size, 0, padded - data_size);
    BOOL ok = gdi().GdiComment(m->rec_dc, (UINT)total, cmt);
    if (cmt != stack_buf) free(cmt);
    return ok != FALSE;
}
void emit_downlevel_blt(GpMeta *m)
{
    if (!m || !m->rec_dc) return;
    const Gdi &g = gdi();
    g.SaveDC(m->rec_dc);
    g.SetICMMode(m->rec_dc, 1 /* ICM_OFF */);
    g.PatBlt(m->rec_dc, 0, 0, 0, 0, 0x00F00021 /* PATCOPY -> EMR_BITBLT without growing bounds */);
    g.RestoreDC(m->rec_dc, -1);
}
UINT alloc_obj_id(GpMeta *m) { UINT id = m->next_obj_id & 0x3fu; m->next_obj_id = (m->next_obj_id + 1u) & 0x3fu; return id; }

/* ---- EMF+ object serialization ---- */
void ser_path(Buf &b, const GpPath &p)
{
    b.u32(kEmfPlusVer);
    b.u32((uint32_t)p.pts.size());
    b.u32(p.fill == FillModeWinding ? 1u : 0u);
    for (const auto &pt : p.pts) { b.f32(pt.X); b.f32(pt.Y); }
    if (!p.types.empty()) b.bytes(p.types.data(), p.types.size());
    b.pad4();
}
bool deser_path(Rd &r, GpPath &p)
{
    uint32_t ver, cnt, fl;
    if (!r.u32(ver) || !r.u32(cnt) || !r.u32(fl)) return false;
    bool comp = (fl & 0x4000u) != 0;
    size_t need = 0;
    if (!tt::checked_mul((size_t)cnt, (size_t)(comp ? 5u : 9u), &need) || !r.ok(need)) return false;
    if (!try_resize_vec(p.pts, cnt) || !try_resize_vec(p.types, cnt)) return false;
    p.fill = (fl & 1) ? FillModeWinding : FillModeAlternate;
    for (uint32_t i = 0; i < cnt; i++) {
        if (comp) { int16_t x, y; if (!r.i16(x) || !r.i16(y)) return false; p.pts[i] = { (REAL)x, (REAL)y }; }
        else { if (!r.f32(p.pts[i].X) || !r.f32(p.pts[i].Y)) return false; }
    }
    if (cnt && !r.bytes(p.types.data(), cnt)) return false;
    size_t pad = (4 - (cnt & 3)) & 3;
    if (pad && r.ok(pad)) r.skip(pad);
    p.newfig = true;
    return true;
}

void ser_brush_data(Buf &b, const GpBrush &br)
{
    b.u32(kEmfPlusVer);
    b.u32((uint32_t)br.type);
    switch (br.type) {
    case BrushTypeSolidColor:
        b.u32(br.color);
        break;
    case BrushTypeHatchFill:
        b.u32((uint32_t)br.hatch); b.u32(br.color); b.u32(br.color2);
        break;
    case BrushTypeLinearGradient: {
        uint32_t fl = 0;
        if (!is_identity(br.xform)) fl |= 0x02u;
        if (!br.preset_c.empty() && br.preset_c.size() == br.preset_p.size()) fl |= 0x04u;
        else if (br.blend_p.size() > 1 && br.blend_p.size() == br.blend_f.size()) fl |= 0x08u;
        b.u32(fl); b.u32((uint32_t)br.wrap);
        b.f32(br.rect.X); b.f32(br.rect.Y); b.f32(br.rect.Width); b.f32(br.rect.Height);
        b.u32(br.color); b.u32(br.color2); b.u32(br.color); b.u32(br.color2);
        if (fl & 0x02u) for (int i = 0; i < 6; i++) b.f32(br.xform.m[i]);
        if (fl & 0x04u) {
            b.u32((uint32_t)br.preset_p.size());
            for (REAL p : br.preset_p) b.f32(p);
            for (ARGB c : br.preset_c) b.u32(c);
        }
        if (fl & 0x08u) {
            b.u32((uint32_t)br.blend_p.size());
            for (REAL p : br.blend_p) b.f32(p);
            for (REAL f : br.blend_f) b.f32(f);
        }
        break;
    }
    default:
        b.u32(br.color);
        break;
    }
}
bool deser_brush_data(Rd &r, GpBrush &br)
{
    uint32_t ver, type;
    if (!r.u32(ver) || !r.u32(type)) return false;
    br = GpBrush();
    br.type = (INT)type;
    switch (type) {
    case BrushTypeSolidColor:
        return r.u32(br.color);
    case BrushTypeHatchFill: {
        uint32_t hs;
        if (!r.u32(hs) || !r.u32(br.color) || !r.u32(br.color2)) return false;
        br.hatch = (INT)hs;
        return true;
    }
    case BrushTypeLinearGradient: {
        uint32_t fl, wrap, r1, r2;
        if (!r.u32(fl) || !r.u32(wrap)) return false;
        br.wrap = (INT)wrap;
        if (!r.f32(br.rect.X) || !r.f32(br.rect.Y) || !r.f32(br.rect.Width) || !r.f32(br.rect.Height)) return false;
        if (!r.u32(br.color) || !r.u32(br.color2) || !r.u32(r1) || !r.u32(r2)) return false;
        if (fl & 0x02u) for (int i = 0; i < 6; i++) if (!r.f32(br.xform.m[i])) return false;
        if (fl & 0x04u) {
            uint32_t n; size_t need = 0;
            if (!r.u32(n) || !tt::checked_mul((size_t)n, (size_t)8u, &need) || !r.ok(need)) return false;
            if (!try_resize_vec(br.preset_p, n) || !try_resize_vec(br.preset_c, n)) return false;
            for (uint32_t i = 0; i < n; i++) if (!r.f32(br.preset_p[i])) return false;
            for (uint32_t i = 0; i < n; i++) if (!r.u32(br.preset_c[i])) return false;
        }
        if (fl & 0x08u) {
            uint32_t n; size_t need = 0;
            if (!r.u32(n) || !tt::checked_mul((size_t)n, (size_t)8u, &need) || !r.ok(need)) return false;
            if (!try_resize_vec(br.blend_p, n) || !try_resize_vec(br.blend_f, n)) return false;
            for (uint32_t i = 0; i < n; i++) if (!r.f32(br.blend_p[i])) return false;
            for (uint32_t i = 0; i < n; i++) if (!r.f32(br.blend_f[i])) return false;
        }
        return true;
    }
    default:
        br.type = BrushTypeSolidColor;
        return r.u32(br.color);
    }
}

void ser_custom_cap(Buf &b, const GpCustomLineCap &cap)
{
    Buf inner;
    inner.u32(kEmfPlusVer);
    inner.u32((uint32_t)cap.type);
    if (cap.type == CustomLineCapTypeAdjustableArrow) {
        inner.f32(cap.arrow_w); inner.f32(cap.arrow_h); inner.f32(cap.arrow_mid);
        inner.u32(cap.arrow_fill ? 1u : 0u);
        inner.u32((uint32_t)cap.stroke_start); inner.u32((uint32_t)cap.stroke_end);
        inner.u32((uint32_t)cap.stroke_join); inner.f32(10.0f); inner.f32(cap.width_scale);
        inner.f32(0); inner.f32(0); inner.f32(0); inner.f32(0);
    } else {
        uint32_t fl = (cap.fill ? 1u : 0u) | (cap.stroke ? 2u : 0u);
        inner.u32(fl);
        inner.u32((uint32_t)cap.base_cap); inner.f32(cap.base_inset);
        inner.u32((uint32_t)cap.stroke_start); inner.u32((uint32_t)cap.stroke_end);
        inner.u32((uint32_t)cap.stroke_join); inner.f32(10.0f); inner.f32(cap.width_scale);
        inner.f32(0); inner.f32(0); inner.f32(0); inner.f32(0);
        if (cap.fill) { Buf pb; ser_path(pb, *cap.fill); inner.u32((uint32_t)pb.v.size()); inner.bytes(pb.v.data(), pb.v.size()); }
        if (cap.stroke) { Buf pb; ser_path(pb, *cap.stroke); inner.u32((uint32_t)pb.v.size()); inner.bytes(pb.v.data(), pb.v.size()); }
    }
    b.u32((uint32_t)inner.v.size());
    b.bytes(inner.v.data(), inner.v.size());
}
std::shared_ptr<const GpCustomLineCap> deser_custom_cap(Rd &r)
{
    uint32_t sz;
    if (!r.u32(sz) || !r.ok(sz)) return nullptr;
    Rd cr{ r.p + r.o, sz, 0 };
    r.skip(sz);
    uint32_t ver, type;
    if (!cr.u32(ver) || !cr.u32(type)) return nullptr;
    auto cap = tt::try_make_shared<GpCustomLineCap>();
    if (!cap) return nullptr;
    cap->type = (INT)type;
    if (type == CustomLineCapTypeAdjustableArrow) {
        uint32_t af, ss, se, sj; REAL ml, z;
        if (!cr.f32(cap->arrow_w) || !cr.f32(cap->arrow_h) || !cr.f32(cap->arrow_mid) || !cr.u32(af) ||
            !cr.u32(ss) || !cr.u32(se) || !cr.u32(sj) || !cr.f32(ml) || !cr.f32(cap->width_scale)) return nullptr;
        cap->arrow_fill = af != 0; cap->stroke_start = (INT)ss; cap->stroke_end = (INT)se; cap->stroke_join = (INT)sj;
        (void)z;
    } else {
        uint32_t fl, bc, ss, se, sj; REAL ml, z[4];
        if (!cr.u32(fl) || !cr.u32(bc) || !cr.f32(cap->base_inset) || !cr.u32(ss) || !cr.u32(se) || !cr.u32(sj) ||
            !cr.f32(ml) || !cr.f32(cap->width_scale)) return nullptr;
        for (int i = 0; i < 4; i++) if (!cr.f32(z[i])) return nullptr;
        cap->base_cap = (INT)bc; cap->stroke_start = (INT)ss; cap->stroke_end = (INT)se; cap->stroke_join = (INT)sj;
        if (fl & 1u) {
            uint32_t ps; if (!cr.u32(ps) || !cr.ok(ps)) return nullptr;
            Rd pr{ cr.p + cr.o, ps, 0 }; cr.skip(ps);
            auto fp = tt::try_make_shared<GpPath>();
            if (!fp || !deser_path(pr, *fp)) return nullptr;
            cap->fill = fp;
        }
        if (fl & 2u) {
            uint32_t ps; if (!cr.u32(ps) || !cr.ok(ps)) return nullptr;
            Rd pr{ cr.p + cr.o, ps, 0 }; cr.skip(ps);
            auto sp = tt::try_make_shared<GpPath>();
            if (!sp || !deser_path(pr, *sp)) return nullptr;
            cap->stroke = sp;
        }
    }
    return cap;
}

void ser_pen(Buf &b, const GpPen &pen)
{
    uint32_t fl = 0;
    if (!is_identity(pen.xform)) fl |= 0x0001u;
    if (pen.start_cap != LineCapFlat) fl |= 0x0002u;
    if (pen.end_cap != LineCapFlat) fl |= 0x0004u;
    if (pen.join != LineJoinMiter) fl |= 0x0008u;
    if (pen.miter_limit != 10.0f) fl |= 0x0010u;
    if (pen.dash_style != DashStyleSolid) fl |= 0x0020u;
    if (pen.dash_cap != DashCapFlat) fl |= 0x0040u;
    if (pen.dash_offset != 0.0f) fl |= 0x0080u;
    if (!pen.custom_dash.empty()) fl |= 0x0100u;
    if (pen.align != 0) fl |= 0x0200u;
    if (!pen.compound.empty()) fl |= 0x0400u;
    if (pen.custom_start) fl |= 0x0800u;
    if (pen.custom_end) fl |= 0x1000u;
    b.u32(kEmfPlusVer); b.u32(0); b.u32(fl); b.u32((uint32_t)pen.unit); b.f32(pen.width);
    if (fl & 0x0001u) for (int i = 0; i < 6; i++) b.f32(pen.xform.m[i]);
    if (fl & 0x0002u) b.u32((uint32_t)pen.start_cap);
    if (fl & 0x0004u) b.u32((uint32_t)pen.end_cap);
    if (fl & 0x0008u) b.u32((uint32_t)pen.join);
    if (fl & 0x0010u) b.f32(pen.miter_limit);
    if (fl & 0x0020u) b.u32((uint32_t)pen.dash_style);
    if (fl & 0x0040u) b.u32((uint32_t)pen.dash_cap);
    if (fl & 0x0080u) b.f32(pen.dash_offset);
    if (fl & 0x0100u) { b.u32((uint32_t)pen.custom_dash.size()); for (REAL d : pen.custom_dash) b.f32(d); }
    if (fl & 0x0200u) b.u32((uint32_t)pen.align);
    if (fl & 0x0400u) { b.u32((uint32_t)pen.compound.size()); for (REAL c : pen.compound) b.f32(c); }
    if (fl & 0x0800u) ser_custom_cap(b, *pen.custom_start);
    if (fl & 0x1000u) ser_custom_cap(b, *pen.custom_end);
    ser_brush_data(b, pen.brush);
}
bool deser_pen(Rd &r, GpPen &pen)
{
    pen = GpPen();
    uint32_t ver, type, fl, unit;
    if (!r.u32(ver) || !r.u32(type) || !r.u32(fl) || !r.u32(unit) || !r.f32(pen.width)) return false;
    pen.unit = (INT)unit;
    if (fl & 0x0001u) for (int i = 0; i < 6; i++) if (!r.f32(pen.xform.m[i])) return false;
    if (fl & 0x0002u) { uint32_t v; if (!r.u32(v)) return false; pen.start_cap = (INT)v; }
    if (fl & 0x0004u) { uint32_t v; if (!r.u32(v)) return false; pen.end_cap = (INT)v; }
    if (fl & 0x0008u) { uint32_t v; if (!r.u32(v)) return false; pen.join = (INT)v; }
    if (fl & 0x0010u) { if (!r.f32(pen.miter_limit)) return false; }
    if (fl & 0x0020u) { uint32_t v; if (!r.u32(v)) return false; pen.dash_style = (INT)v; }
    if (fl & 0x0040u) { uint32_t v; if (!r.u32(v)) return false; pen.dash_cap = (INT)v; }
    if (fl & 0x0080u) { if (!r.f32(pen.dash_offset)) return false; }
    if (fl & 0x0100u) { uint32_t n; size_t need = 0; if (!r.u32(n) || !tt::checked_mul((size_t)n, (size_t)4u, &need) || !r.ok(need) || !try_resize_vec(pen.custom_dash, n)) return false; for (uint32_t i = 0; i < n; i++) if (!r.f32(pen.custom_dash[i])) return false; }
    if (fl & 0x0200u) { uint32_t v; if (!r.u32(v)) return false; pen.align = (INT)v; }
    if (fl & 0x0400u) { uint32_t n; size_t need = 0; if (!r.u32(n) || !tt::checked_mul((size_t)n, (size_t)4u, &need) || !r.ok(need) || !try_resize_vec(pen.compound, n)) return false; for (uint32_t i = 0; i < n; i++) if (!r.f32(pen.compound[i])) return false; }
    if (fl & 0x0800u) { pen.custom_start = deser_custom_cap(r); if (!pen.custom_start) return false; }
    if (fl & 0x1000u) { pen.custom_end = deser_custom_cap(r); if (!pen.custom_end) return false; }
    return deser_brush_data(r, pen.brush);
}

UINT count_rgn_combines(const RTree &t)
{
    if (!t) return 0;
    UINT total = 0;
    std::vector<const RNode *> stk;
    stk.push_back(t.get());
    while (!stk.empty()) {
        const RNode *n = stk.back();
        stk.pop_back();
        if (!n || n->kind != RN_COMBINE) continue;
        total++;
        if (n->b) stk.push_back(n->b.get());
        if (n->a) stk.push_back(n->a.get());
    }
    return total;
}
void ser_rgn_node(Buf &b, const RTree &t)
{
    std::vector<const RNode *> stk;
    stk.push_back(t.get());
    while (!stk.empty()) {
        const RNode *n = stk.back();
        stk.pop_back();
        if (!n || n->kind == RN_EMPTY) { b.u32(0x10000002u); continue; }
        if (n->kind == RN_INFINITE) { b.u32(0x10000003u); continue; }
        if (n->kind == RN_RECT) { b.u32(0x10000000u); b.f32(n->rc.X); b.f32(n->rc.Y); b.f32(n->rc.Width); b.f32(n->rc.Height); continue; }
        if (n->kind == RN_PATH) { Buf pb; ser_path(pb, n->path); b.u32(0x10000001u); b.u32((uint32_t)pb.v.size()); b.bytes(pb.v.data(), pb.v.size()); continue; }
        if (n->kind == RN_COMBINE) {
            uint32_t op = (uint32_t)(!n->swapped ? n->op : n->op == CombineModeExclude ? CombineModeComplement :
                                     n->op == CombineModeComplement ? CombineModeExclude : n->op);
            b.u32(op);
            if (n->swapped) { stk.push_back(n->a.get()); stk.push_back(n->b.get()); }
            else { stk.push_back(n->b.get()); stk.push_back(n->a.get()); }
        }
    }
}
RTree deser_rgn_node(Rd &r)
{
    struct Frame { int op; bool have_a; RTree a; };
    std::vector<Frame> stk;
    for (;;) {
        uint32_t kind;
        if (!r.u32(kind)) return nullptr;
        if (kind >= 1 && kind <= 5) {
            if (!tt::try_vec_grow(stk, stk.size() + 1)) return nullptr;
            stk.push_back({ (int)kind, false, nullptr });
            continue;
        }
        RTree cur;
        if (kind == 0x10000002u) cur = rn_empty();
        else if (kind == 0x10000003u) cur = rn_infinite();
        else if (kind == 0x10000000u) {
            REAL x, y, w, h;
            if (!r.f32(x) || !r.f32(y) || !r.f32(w) || !r.f32(h)) return nullptr;
            cur = rn_rect(x, y, w, h);
        } else if (kind == 0x10000001u) {
            uint32_t ps; if (!r.u32(ps) || !r.ok(ps)) return nullptr;
            Rd pr{ r.p + r.o, ps, 0 }; r.skip(ps);
            GpPath p; if (!deser_path(pr, p)) return nullptr;
            cur = rn_path(p);
        } else {
            return nullptr;
        }
        if (!cur) return nullptr;
        while (!stk.empty()) {
            Frame &top = stk.back();
            if (!top.have_a) {
                top.a = std::move(cur);
                top.have_a = true;
                break;
            }
            cur = rn_combine(top.a, cur, top.op);
            stk.pop_back();
            if (!cur) return nullptr;
        }
        if (stk.empty()) return cur;
    }
}

UINT emit_obj_brush(GpMeta *m, const GpBrush &br)
{
    UINT id = alloc_obj_id(m);
    Buf b; ser_brush_data(b, br);
    emit_ep(m, EmfPlusObject, (WORD)((ObjBrush << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}
UINT emit_obj_pen(GpMeta *m, const GpPen &pen)
{
    UINT id = alloc_obj_id(m);
    Buf b; ser_pen(b, pen);
    emit_ep(m, EmfPlusObject, (WORD)((ObjPen << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}
UINT emit_obj_path(GpMeta *m, const GpPath &p)
{
    UINT id = alloc_obj_id(m);
    Buf b; ser_path(b, p);
    emit_ep(m, EmfPlusObject, (WORD)((ObjPath << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}
UINT emit_obj_region(GpMeta *m, const RTree &t)
{
    UINT id = alloc_obj_id(m);
    Buf b; b.u32(kEmfPlusVer); b.u32(count_rgn_combines(t)); ser_rgn_node(b, t);
    emit_ep(m, EmfPlusObject, (WORD)((ObjRegion << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}
UINT emit_obj_font(GpMeta *m, const GpFont &f)
{
    UINT id = alloc_obj_id(m);
    size_t len = 0; while (len < 32 && f.family.name[len]) len++;
    Buf b;
    b.u32(kEmfPlusVer); b.f32(f.size); b.u32((uint32_t)f.unit); b.u32((uint32_t)f.style); b.u32(0); b.u32((uint32_t)len);
    for (size_t i = 0; i < len; i++) b.u16((uint16_t)f.family.name[i]);
    b.pad4();
    emit_ep(m, EmfPlusObject, (WORD)((ObjFont << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}
bool emit_obj_image(GpMeta *m, GpImage *img, UINT *out_id)
{
    tt::TryBuf b;
    auto push_u32 = [&](uint32_t x) -> bool {
        BYTE tmp[4];
        tt_wr32_le(tmp, x);
        return b.append(tmp, 4);
    };
    if (!push_u32(kEmfPlusVer)) return false;
    if (img->type == ImageTypeMetafile) {
        GpMeta *sm = meta_of(img);
        if (!push_u32(2 /* ImageDataTypeMetafile */) ||
            !push_u32(sm ? sm->hdr.Type : (UINT)MetafileTypeEmf))
            return false;
        UINT n = (sm && sm->emf) ? gdi().GetEnhMetaFileBits(sm->emf, 0, nullptr) : 0;
        HeapBytes mb(n);
        if (n && (!mb.p || gdi().GetEnhMetaFileBits(sm->emf, n, mb.p) != n)) return false;
        if (!push_u32(n) || (n && !b.append(mb.p, n))) return false;
    } else {
        GpBitmap *bm = (GpBitmap *)img;
        GpPxSnap snap = bm->source_pbgra();
        const BYTE *px = snap.p;
        INT st = snap.stride;
        UINT bw = snap.w, bh = snap.h;
        uint64_t row64 = (uint64_t)bw * 4u;
        size_t img_bytes = 0;
        if (!px || st == 0 || !bw || !bh || row64 > 0x7FFFFFFFu || !wic_alloc_size(bw, bh, 4, &img_bytes) || img_bytes > 0xFFFFFFECu - 28u)
            return false;
        size_t row = (size_t)row64;
        uint64_t abs_st = st < 0 ? (uint64_t)(-(int64_t)st) : (uint64_t)st;
        if (abs_st < row) return false;
        uint64_t span = 0;
        if (!tt::checked_mul((uint64_t)(bh - 1u), abs_st, &span) || span > (uint64_t)UINTPTR_MAX) return false;
        uintptr_t base = (uintptr_t)px;
        if (st < 0) {
            if (span > base || row > UINTPTR_MAX - base) return false;
        } else {
            if (span > UINTPTR_MAX - base || row > UINTPTR_MAX - base - (uintptr_t)span) return false;
        }
        if (!push_u32(1 /* ImageDataTypeBitmap */) ||
            !push_u32(bw) || !push_u32(bh) || !push_u32((uint32_t)row) ||
            !push_u32((uint32_t)PF_32bppPARGB) || !push_u32(1 /* Pixel */))
            return false;
        size_t px_off = b.size(), total_need = 0;
        if (!tt::checked_add(px_off, img_bytes, &total_need) || !b.resize(total_need)) return false;
        for (UINT y = 0; y < bh; y++) {
            size_t off = (size_t)y * (size_t)abs_st;
            const BYTE *src_row = st < 0 ? px - off : px + off;
            if (!tt_peek_copy(b.bytes() + px_off + (size_t)y * row, src_row, row)) return false;
        }
    }
    static const BYTE zeros[3] = {};
    size_t pad = (4u - (b.size() & 3u)) & 3u;
    if (pad && !b.append(zeros, pad)) return false;
    if (b.size() > 0xFFFFFFECu) return false;
    UINT id = alloc_obj_id(m);
    if (!emit_ep(m, EmfPlusObject, (WORD)((ObjImage << 8) | id), b.data(), (UINT)b.size())) return false;
    *out_id = id;
    return true;
}
UINT emit_obj_imgattr(GpMeta *m, const GpImageAttributes &ia)
{
    UINT id = alloc_obj_id(m);
    Buf b;
    b.u32(kEmfPlusVer); b.u32(0); b.u32((uint32_t)ia.wrap); b.u32(ia.outside); b.u32(ia.clamp ? 1u : 0u); b.u32(0);
    emit_ep(m, EmfPlusObject, (WORD)((ObjImageAttributes << 8) | id), b.v.data(), (UINT)b.v.size());
    return id;
}

/* MetafileHeader of an EMF/EMF+ (scans EMR_GDICOMMENT("EMF+") for EmfPlusHeader) */
bool emf_header(HANDLE emf, MetafileHeader_ &h)
{
    BYTE eh[108] = {};
    const Gdi &g = gdi();
    if (!emf || g.GetEnhMetaFileHeader(emf, sizeof eh, eh) < 88) return false;
    RECTL_ fr; memcpy(&fr, eh + 24, 16);
    LONG dev[2], mm[2]; memcpy(dev, eh + 72, 8); memcpy(mm, eh + 80, 8);
    DWORD nrec = tt_rd32_le(eh + 52);
    if (!nrec || dev[0] <= 0 || dev[1] <= 0 || mm[0] <= 0 || mm[1] <= 0) return false;
    memset(&h, 0, sizeof h);
    h.Type = MetafileTypeEmf;
    memcpy(&h.Size, eh + 48, 4);
    memcpy(&h.Version, eh + 44, 4);
    h.DpiX = (REAL)(dev[0] * 25.4 / mm[0]);
    h.DpiY = (REAL)(dev[1] * 25.4 / mm[1]);
    h.X = round_i(fr.left / 2540.0 * h.DpiX); h.Y = round_i(fr.top / 2540.0 * h.DpiY);
    h.Width = round_i(((double)fr.right - fr.left) / 2540.0 * h.DpiX); h.Height = round_i(((double)fr.bottom - fr.top) / 2540.0 * h.DpiY);
    memcpy(h.u.Emf, eh, 88);
    UINT n = g.GetEnhMetaFileBits(emf, 0, nullptr);
    if (n >= 88) {
        HeapBytes bits(n);
        if (bits.p && g.GetEnhMetaFileBits(emf, n, bits.p) == n) {
            size_t o = 0;
            while (o <= n && n - o >= 8) {
                DWORD rt = tt_rd32_le(&bits.p[o]), rs = tt_rd32_le(&bits.p[o + 4]);
                if (rs < 8 || rs > n - o) break;
                if (rt == 70 /* EMR_GDICOMMENT */ && rs >= 16) {
                    DWORD cb = tt_rd32_le(&bits.p[o + 8]);
                    if (cb >= 16 && cb <= rs - 12 && !memcmp(&bits.p[o + 12], "EMF+", 4)) {
                        size_t eo = 4;
                        while (eo <= cb && cb - eo >= 12) {
                            WORD et = tt_rd16_le(&bits.p[o + 12 + eo]);
                            WORD ef = tt_rd16_le(&bits.p[o + 12 + eo + 2]);
                            DWORD es = tt_rd32_le(&bits.p[o + 12 + eo + 4]);
                            DWORD ed = tt_rd32_le(&bits.p[o + 12 + eo + 8]);
                            if (es < 12 || es > cb - eo || ed > es - 12) break;
                            if (et == EmfPlusHeader && ed >= 16) {
                                const BYTE *hd = &bits.p[o + 12 + eo + 12];
                                h.Type = (ef & 1) ? MetafileTypeEmfPlusDual : MetafileTypeEmfPlusOnly;
                                h.Version = tt_rd32_le(hd + 0);
                                h.EmfPlusFlags = tt_rd32_le(hd + 4);
                                h.LogicalDpiX = (INT)tt_rd32_le(hd + 8);
                                h.LogicalDpiY = (INT)tt_rd32_le(hd + 12);
                                h.EmfPlusHeaderSize = (INT)es;
                                return true;
                            }
                            eo += es;
                        }
                    }
                }
                o += rs;
                if (rt == 14) break;
            }
        }
    }
    return true;
}

/* the EMF played into a w x h top-down PBGRA buffer: alpha from a play on black and one on white */
bool render(HANDLE emf, UINT w, UINT h, BYTE *out, INT stride)
{
    const Gdi &g = gdi();
    HDC dc = g.CreateCompatibleDC(nullptr);
    if (!dc) return false;
    BIH_ bi = { sizeof bi, (LONG)w, -(LONG)h, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits[2] = {};
    HANDLE dib[2] = { g.CreateDIBSection(nullptr, &bi, 0, &bits[0], nullptr, 0), g.CreateDIBSection(nullptr, &bi, 0, &bits[1], nullptr, 0) };
    bool ok = dib[0] && dib[1] && bits[0] && bits[1];
    RECTL_ rc = { 0, 0, (LONG)w, (LONG)h };
    for (int k = 0; ok && k < 2; k++) {
        memset(bits[k], k ? 0xff : 0, (size_t)w * h * 4);
        HANDLE old = g.SelectObject(dc, dib[k]);
        g.PlayEnhMetaFile(dc, emf, &rc);
        g.SelectObject(dc, old);
    }
    if (ok)
        for (UINT y = 0; y < h; y++) {
            const BYTE *b = (const BYTE *)bits[0] + (size_t)y * w * 4, *wt = (const BYTE *)bits[1] + (size_t)y * w * 4;
            BYTE *d = out + (intptr_t)y * stride;
            for (UINT x = 0; x < w; x++) {
                int diff = std::max({ wt[4 * x] - b[4 * x], wt[4 * x + 1] - b[4 * x + 1], wt[4 * x + 2] - b[4 * x + 2], 0 });
                BYTE a = (BYTE)(255 - std::min(diff, 255));
                d[4 * x] = std::min(b[4 * x], a); d[4 * x + 1] = std::min(b[4 * x + 1], a); d[4 * x + 2] = std::min(b[4 * x + 2], a);
                d[4 * x + 3] = a;
            }
        }
    for (HANDLE d : dib) if (d) g.DeleteObject(d);
    g.DeleteDC(dc);
    return ok;
}

GpStatus new_metafile(HANDLE emf, const MetafileHeader_ &hdr, UINT mtype, GpBitmap **out)
{
    const double cap = 64.0 * 1024 * 1024;
    double fw = std::max(hdr.Width, 1), fh = std::max(hdr.Height, 1), k = fw * fh > cap ? sqrt(cap / (fw * fh)) : 1;
    UINT w = emf ? (UINT)std::max(fw * k, 1.0) : 1u;
    UINT h = emf ? (UINT)std::max(fh * k, 1.0) : 1u;
    if (emf) { w = (UINT)std::min<double>(w, cap); h = (UINT)std::min<double>(h, std::floor(cap / w)); }
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new(w, h, PF_32bppPARGB, &b);
    if (st != Ok) return st;
    if (emf && mtype <= MetafileTypeEmf && !render(emf, w, h, b->bits, b->stride)) { gp_bitmap_destroy(b); return OutOfMemory; }
    b->type = ImageTypeMetafile;
    b->raw = mtype <= MetafileTypeWmfPlaceable ? ImageFormatWMF : ImageFormatEMF;
    b->dpix = emf ? (REAL)(hdr.DpiX * (w / fw)) : hdr.DpiX;
    b->dpiy = emf ? (REAL)(hdr.DpiY * (h / fh)) : hdr.DpiY;
    b->flags = 0x2 /* HasAlpha */ | 0x40000 /* ReadOnly */;
    b->meta = new (std::nothrow) GpMeta();
    if (!b->meta) { gp_bitmap_destroy(b); return OutOfMemory; }
    b->meta->emf = emf; b->meta->hdr = hdr; b->meta->mtype = mtype;
    b->meta->hdr.Type = mtype;
    if (!tt_poke(out, b)) { b->meta->emf = nullptr; gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}
GpStatus from_emf(HANDLE emf, GpBitmap **out)
{
    MetafileHeader_ h;
    if (!emf_header(emf, h)) return GenericError;
    return new_metafile(emf, h, h.Type, out);
}
GpStatus from_wmf_bits(const BYTE *bits, UINT n, const WmfPlaceable_ *pl, GpBitmap **out)
{
    if (n < sizeof(METAHEADER_)) return GenericError;
    METAFILEPICT_ mfp = { 8 /* MM_ANISOTROPIC */, 0, 0, nullptr };
    if (pl && pl->Inch > 0) {
        mfp.xExt = (LONG)((pl->Right - pl->Left) * 2540LL / pl->Inch);
        mfp.yExt = (LONG)((pl->Bottom - pl->Top) * 2540LL / pl->Inch);
    }
    HANDLE emf = gdi().SetWinMetaFileBits(n, bits, nullptr, pl && pl->Inch > 0 ? &mfp : nullptr);
    if (!emf) return GenericError;
    MetafileHeader_ h;
    if (!emf_header(emf, h)) { gdi().DeleteEnhMetaFile(emf); return GenericError; }
    METAHEADER_ mh; memcpy(&mh, bits, sizeof mh);
    h.Size = mh.mtSize * 2; h.Version = mh.mtVersion;
    memset(&h.u, 0, sizeof h.u); h.u.Wmf = mh;
    GpBitmap *b = nullptr;
    if (pl && pl->Inch > 0) {
        h.DpiX = h.DpiY = pl->Inch;
        h.X = pl->Left; h.Y = pl->Top; h.Width = pl->Right - pl->Left; h.Height = pl->Bottom - pl->Top;
        MetafileHeader_ px = h;
        px.Width = round_i(h.Width * 96.0 / pl->Inch); px.Height = round_i(h.Height * 96.0 / pl->Inch);
        GpStatus st = new_metafile(emf, px, MetafileTypeWmfPlaceable, &b);
        if (st != Ok) { gdi().DeleteEnhMetaFile(emf); return st; }
        b->meta->hdr = h; b->meta->hdr.Type = MetafileTypeWmfPlaceable;
        if (!tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
        return Ok;
    }
    GpStatus st = new_metafile(emf, h, MetafileTypeWmf, &b);
    if (st != Ok) { gdi().DeleteEnhMetaFile(emf); return st; }
    b->raw = ImageFormatEMF;
    if (!tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}
GpStatus from_bytes(const BYTE *p, size_t n, GpBitmap **out)
{
    if (n > UINT32_MAX) return GenericError;
    if (n >= 88 && p[0] == 1 && !p[1] && !p[2] && !p[3] && !memcmp(p + 40, " EMF", 4)) {
        HANDLE emf = gdi().SetEnhMetaFileBits((UINT)n, p);
        if (!emf) return GenericError;
        GpStatus st = from_emf(emf, out);
        if (st != Ok) gdi().DeleteEnhMetaFile(emf);
        return st;
    }
    if (n >= 22 + 18 && p[0] == 0xd7 && p[1] == 0xcd && p[2] == 0xc6 && p[3] == 0x9a) {
        WmfPlaceable_ pl; memcpy(&pl, p, sizeof pl);
        return from_wmf_bits(p + 22, (UINT)(n - 22), &pl, out);
    }
    if (n >= 18 && (p[0] == 1 || p[0] == 2) && !p[1] && p[2] == 9 && !p[3]) return from_wmf_bits(p, (UINT)n, nullptr, out);
    return GenericError;
}
GpStatus read_file(const WCHAR *name, wic_buf &v)
{
    const Gdi &g = gdi();
    HANDLE h = g.CreateFileW(name, 0x80000000, 1, nullptr, 3, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return GenericError;
    int64_t size = 0;
    GpStatus st = g.GetFileSizeEx(h, &size) && size > 0 &&
                  (uint64_t)size <= (uint64_t)UINT32_MAX && (uint64_t)size <= (uint64_t)SIZE_MAX
                  ? Ok : GenericError;
    if (st == Ok && !tt::try_alloc_probe((size_t)size)) st = OutOfMemory;
    if (st == Ok && !v.alloc((size_t)size)) st = OutOfMemory;
    if (st == Ok) {
        size_t rem = (size_t)size, off = 0;
        while (rem > 0) {
            DWORD want = (DWORD)std::min<size_t>(rem, 64u << 20);
            DWORD got = 0;
            if (!tt_file_read_host(h, v.p + off, want, &got, nullptr) || !got || got > want) { st = GenericError; break; }
            off += got;
            rem -= got;
        }
    }
    g.CloseHandle(h);
    return st;
}
GpStatus read_stream(IStream_ *s, tt::TryBuf &v)
{
    v.reset();
    if (!tt_probe_com_iface(s, 14, true)) return InvalidParameter;
    STATSTG_ *gst = static_cast<STATSTG_ *>(tt_heap_alloc(sizeof(STATSTG_), true));
    if (!gst) return OutOfMemory;
    tt::UnwindUndo gst_undo(gst, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = s->Stat(gst, 1); }
    uint64_t cb = gst->cbSize;
    gst_undo.end();
    tt_heap_free(gst);
    if (hr < 0 || cb < 18 || cb > (uint64_t)UINT32_MAX || cb > (uint64_t)SIZE_MAX) return GenericError;
    { tt::AppCall app; hr = s->Seek(0, 0, nullptr); }
    if (hr < 0) return GenericError;
    size_t n = (size_t)cb, head = std::min<size_t>(n, 44);
    hr = tt_istream_read_all(s, v, head);
    if (hr == E_OUTOFMEMORY) return OutOfMemory;
    if (hr < 0 || v.size() != head) { v.reset(); return GenericError; }
    const BYTE *chunk = v.bytes();
    bool emf = n >= 88 && chunk[0] == 1 && !chunk[1] && !chunk[2] && !chunk[3] && !memcmp(chunk + 40, " EMF", 4);
    bool apm = chunk[0] == 0xd7 && chunk[1] == 0xcd && chunk[2] == 0xc6 && chunk[3] == 0x9a;
    bool wmf = (chunk[0] == 1 || chunk[0] == 2) && !chunk[1] && chunk[2] == 9 && !chunk[3];
    if (!emf && !apm && !wmf) { v.reset(); return GenericError; }
    if (n > head) {
        if (!tt::can_alloc_hw(n)) { v.reset(); return OutOfMemory; }
        hr = tt_istream_read_all(s, v, n - head, true);
        if (hr == E_OUTOFMEMORY) return OutOfMemory;
        if (hr < 0 || v.size() != n) { v.reset(); return GenericError; }
    }
    return Ok;
}

/* flush any buffered GDI EMF records in m->played onto m->play.g */
GpStatus flush_played_gdi(GpMeta *m)
{
    if (!m->played_size || !m->play.active || !m->play.emf_bits || m->play.emf_hsize < 88) {
        m->played_size = 0; m->played_n = 0;
        return Ok;
    }
    const Gdi &gd = gdi();
    DWORD eof[5] = { 14, 20, 0, 16, 20 };
    size_t total_sz = 0;
    if (!tt::checked_add(m->play.emf_hsize, m->played_size, &total_sz) ||
        !tt::checked_add(total_sz, (size_t)20u, &total_sz) ||
        total_sz > UINT32_MAX || m->played_n > UINT32_MAX - 2u ||
        !tt::can_alloc_hw(total_sz)) {
        m->played_size = 0; m->played_n = 0;
        return OutOfMemory;
    }
    DWORD total = (DWORD)total_sz, recs = m->played_n + 2u;
    BYTE *emf = (BYTE *)malloc(total);
    if (!emf) { m->played_size = 0; m->played_n = 0; return OutOfMemory; }
    memcpy(emf, m->play.emf_bits, m->play.emf_hsize);
    memcpy(emf + m->play.emf_hsize, m->played, m->played_size);
    memcpy(emf + m->play.emf_hsize + m->played_size, eof, 20);
    tt_wr32_le(&emf[48], total); tt_wr32_le(&emf[52], recs);
    m->played_size = 0; m->played_n = 0;
    HANDLE e = gd.SetEnhMetaFileBits(total, emf);
    free(emf);
    if (!e) return GenericError;
    MetafileHeader_ gh = m->hdr;
    gh.Type = MetafileTypeEmf;
    GpBitmap *pic = nullptr;
    GpStatus st = new_metafile(e, gh, MetafileTypeEmf, &pic);
    if (st != Ok) { gd.DeleteEnhMetaFile(e); return st; }
    /* Temporarily restore outer graphics state so GdipDrawImagePointsRect draws pic into dst cleanly */
    GpGraphics *g = m->play.g;
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS)) { gp_bitmap_destroy(pic); return InvalidParameter; }
    GpState cur_st = g->st;
    GpMatrix cur_dcx = g->dc_xform;
    REAL cur_dx = g->dpix, cur_dy = g->dpiy;
    g->st = m->play.saved_st; g->dc_xform = m->play.saved_dc_xform; g->dpix = m->play.saved_dpix; g->dpiy = m->play.saved_dpiy;
    REAL k = m->play.src_unit == UnitPixel ? 1 : unit_px(m->play.src_unit, m->hdr.DpiX);
    REAL rx = (REAL)pic->w / (REAL)std::max(m->hdr.Width, 1), ry = (REAL)pic->h / (REAL)std::max(m->hdr.Height, 1);
    st = gpa().DrawImagePointsRect(g, pic, m->play.dst, 3,
        (m->play.src.X * k - m->hdr.X) * rx, (m->play.src.Y * k - m->hdr.Y) * ry,
        m->play.src.Width * k * rx, m->play.src.Height * k * ry,
        UnitPixel, m->play.ia, nullptr, nullptr);
    if (gp_obj_valid(g, GP_KIND_GRAPHICS)) {
        g->st = cur_st; g->dc_xform = cur_dcx; g->dpix = cur_dx; g->dpiy = cur_dy;
    }
    gp_bitmap_destroy(pic);
    return st;
}

void begin_play_ctx(GpMeta *m, GpGraphics *g, const GpPointF dst[3], const GpRectF &src, INT unit, const GpImageAttributes *ia, const BYTE *bits, size_t hsize)
{
    PlayCtx &pc = m->play;
    pc.clear_objs();
    pc.g = g; pc.dst[0] = dst[0]; pc.dst[1] = dst[1]; pc.dst[2] = dst[2];
    pc.src = src; pc.src_unit = unit; pc.ia = ia;
    pc.emf_bits = bits; pc.emf_hsize = hsize;
    pc.saved_st = g->st; pc.saved_stack = g->saved; pc.saved_dc_xform = g->dc_xform;
    pc.saved_dpix = g->dpix; pc.saved_dpiy = g->dpiy;
    pc.emfp_started = false;
    /* Compute metafile-pixel -> destination-device-pixel affine transform */
    GpMatrix dm = device_matrix(g);
    GpPointF dp[3] = { xf(dm, dst[0].X, dst[0].Y), xf(dm, dst[1].X, dst[1].Y), xf(dm, dst[2].X, dst[2].Y) };
    REAL k = unit == UnitPixel ? 1.0f : unit_px(unit, m->hdr.DpiX > 0 ? m->hdr.DpiX : 96.0f);
    REAL sx0 = src.X * k, sy0 = src.Y * k, sw = src.Width * k, sh = src.Height * k;
    GpMatrix mm;
    if (fabsf(sw) > 1e-6f && fabsf(sh) > 1e-6f) {
        mm.m[0] = (dp[1].X - dp[0].X) / sw; mm.m[1] = (dp[1].Y - dp[0].Y) / sw;
        mm.m[2] = (dp[2].X - dp[0].X) / sh; mm.m[3] = (dp[2].Y - dp[0].Y) / sh;
        mm.m[4] = dp[0].X - sx0 * mm.m[0] - sy0 * mm.m[2];
        mm.m[5] = dp[0].Y - sx0 * mm.m[1] - sy0 * mm.m[3];
    }
    pc.meta_to_dev = mm;
    /* Destination clip parallelogram in device coordinates (constrains EmfPlusClear & drawing to dst) */
    GpPath cp;
    cp.pts = { dp[0], dp[1], { dp[1].X + dp[2].X - dp[0].X, dp[1].Y + dp[2].Y - dp[0].Y }, dp[2] };
    cp.types = { PathPointTypeStart, PathPointTypeLine, PathPointTypeLine, (BYTE)(PathPointTypeLine | PathPointTypeCloseSubpath) };
    RTree pr = rn_path(cp);
    pc.dst_clip = g->st.clip ? rn_combine(g->st.clip, pr, CombineModeIntersect) : pr;
    pc.active = true;
}
void ensure_emfp_state(GpMeta *m)
{
    PlayCtx &pc = m->play;
    if (pc.emfp_started || !gp_obj_valid(pc.g, GP_KIND_GRAPHICS)) return;
    pc.emfp_started = true;
    GpGraphics *g = pc.g;
    g->saved.clear();
    g->st = GpState();
    g->st.clip = pc.dst_clip;
    g->st.base_clip = pc.dst_clip;
    g->dc_xform = pc.meta_to_dev;
    g->dpix = m->hdr.LogicalDpiX > 0 ? (REAL)m->hdr.LogicalDpiX : (m->hdr.DpiX > 0 ? m->hdr.DpiX : 96.0f);
    g->dpiy = m->hdr.LogicalDpiY > 0 ? (REAL)m->hdr.LogicalDpiY : (m->hdr.DpiY > 0 ? m->hdr.DpiY : 96.0f);
}
void end_play_ctx(GpMeta *m)
{
    PlayCtx &pc = m->play;
    if (!pc.active) return;
    GpGraphics *g = pc.g;
    if (pc.emfp_started && gp_obj_valid(g, GP_KIND_GRAPHICS)) {
        g->st = pc.saved_st; g->saved = std::move(pc.saved_stack);
        g->dc_xform = pc.saved_dc_xform; g->dpix = pc.saved_dpix; g->dpiy = pc.saved_dpiy;
    }
    pc.saved_stack.clear();
    pc.clear_objs();
    pc.emf_bits = nullptr; pc.emf_hsize = 0; pc.g = nullptr; pc.active = false; pc.emfp_started = false;
}

GpStatus play_emfplus_record(GpMeta *m, INT type, UINT flags, UINT size, const BYTE *data)
{
    PlayCtx &pc = m->play;
    if (!pc.active || !gp_obj_valid(pc.g, GP_KIND_GRAPHICS)) return Ok;
    /* Flush any pending GDI records before executing an EMF+ drawing/EOF record */
    if (m->played_size && type != EmfPlusHeader && type != EmfPlusGetDC) {
        GpStatus fst = flush_played_gdi(m);
        if (fst != Ok) return fst;
    }
    if (type == EmfPlusHeader) {
        ensure_emfp_state(m);
        if (size >= 16 && data) {
            UINT ldx = tt_rd32_le(data + 8), ldy = tt_rd32_le(data + 12);
            if (ldx > 0) pc.g->dpix = (REAL)ldx;
            if (ldy > 0) pc.g->dpiy = (REAL)ldy;
        }
        return Ok;
    }
    if (type == EmfPlusEndOfFile || type == EmfPlusComment || type == EmfPlusGetDC) return Ok;
    ensure_emfp_state(m);
    GpGraphics *g = pc.g;
    const GpApi &A = gpa();
    Rd r{ data, size, 0 };

    auto resolve_brush = [&](bool solid_flag, uint32_t id_or_argb, GpBrush &tmp) -> GpBrush * {
        if (solid_flag) {
            tmp = GpBrush(); tmp.type = BrushTypeSolidColor; tmp.color = id_or_argb;
            gp_obj_reg(&tmp, GP_KIND_BRUSH);
            return &tmp;
        }
        if (id_or_argb < 64 && pc.objs[id_or_argb].type == ObjBrush) return &pc.objs[id_or_argb].brush;
        return nullptr;
    };

    switch (type) {
    case EmfPlusObject: {
        UINT id = flags & 0x3fu;
        UINT otype = (flags >> 8) & 0x7fu;
        PlayObj &slot = pc.objs[id];
        slot.clear();
        switch (otype) {
        case ObjBrush:
            if (!deser_brush_data(r, slot.brush)) return GenericError;
            gp_obj_reg(&slot.brush, GP_KIND_BRUSH);
            slot.type = ObjBrush;
            return Ok;
        case ObjPen:
            if (!deser_pen(r, slot.pen)) return GenericError;
            gp_obj_reg(&slot.pen, GP_KIND_PEN);
            slot.type = ObjPen;
            return Ok;
        case ObjPath:
            if (!deser_path(r, slot.path)) return GenericError;
            gp_obj_reg(&slot.path, GP_KIND_PATH);
            slot.type = ObjPath;
            return Ok;
        case ObjRegion: {
            uint32_t ver, cnt;
            if (!r.u32(ver) || !r.u32(cnt)) return GenericError;
            RTree t = deser_rgn_node(r);
            if (!t) return GenericError;
            slot.rgn.t = t;
            gp_obj_reg(&slot.rgn, GP_KIND_REGION);
            slot.type = ObjRegion;
            return Ok;
        }
        case ObjFont: {
            uint32_t ver, unit, style, res, len; REAL em;
            size_t need = 0, name_cnt = 0, name_bytes = 0;
            if (!r.u32(ver) || !r.f32(em) || !r.u32(unit) || !r.u32(style) || !r.u32(res) || !r.u32(len) ||
                !tt::checked_mul((size_t)len, (size_t)2u, &need) || !r.ok(need))
                return GenericError;
            if (!tt::checked_add((size_t)len, (size_t)1u, &name_cnt) || !tt::checked_mul(name_cnt, sizeof(WCHAR), &name_bytes))
                return OutOfMemory;
            std::unique_ptr<WCHAR[], decltype(&free)> name((WCHAR *)calloc(1, name_bytes), free);
            if (!name) return OutOfMemory;
            for (uint32_t i = 0; i < len; i++) { uint16_t ch; if (!r.u16(ch)) return GenericError; name[i] = (WCHAR)ch; }
            GpFontFamily *fam = nullptr;
            if (A.CreateFontFamilyFromName(name.get(), nullptr, &fam) != Ok || !fam)
                A.GetGenericFontFamilySansSerif(&fam);
            if (fam) {
                A.CreateFont(fam, em, (INT)style, (INT)unit, &slot.font);
                A.DeleteFontFamily(fam);
            }
            if (!slot.font) return GenericError;
            slot.type = ObjFont;
            return Ok;
        }
        case ObjImage: {
            uint32_t ver, itype;
            if (!r.u32(ver) || !r.u32(itype)) return GenericError;
            if (itype == 2 /* Metafile */) {
                uint32_t mtype, msz;
                if (!r.u32(mtype) || !r.u32(msz) || !r.ok(msz)) return GenericError;
                GpBitmap *mb = nullptr;
                if (from_bytes(r.p + r.o, msz, &mb) != Ok) return GenericError;
                slot.img = mb; slot.type = ObjImage;
                return Ok;
            }
            if (itype == 1 /* Bitmap */) {
                uint32_t bw, bh, bstride, bfmt, btype;
                if (!r.u32(bw) || !r.u32(bh) || !r.u32(bstride) || !r.u32(bfmt) || !r.u32(btype)) return GenericError;
                if (btype == 1 /* Pixel */) {
                    uint32_t bpp = (bfmt >> 8) & 0xFFu;
                    uint64_t min_row = bpp ? (((uint64_t)bw * bpp + 7u) / 8u) : 0;
                    size_t need = 0;
                    if (bw == 0 || bh == 0 || bpp == 0 || bstride == 0 ||
                        (uint64_t)bstride < min_row || !tt::checked_mul((size_t)bstride, (size_t)bh, &need) || !r.ok(need))
                        return GenericError;
                    GpBitmap *bm = nullptr;
                    if (gp_bitmap_new(bw, bh, (PixelFormat)bfmt, &bm) != Ok) return GenericError;
                    size_t row = std::min<size_t>(bstride, (size_t)abs(bm->stride));
                    for (UINT y = 0; y < bh; y++) memcpy(bm->bits + (size_t)y * (size_t)bm->stride, r.p + r.o + (size_t)y * bstride, row);
                    bm->dirty();
                    slot.img = bm; slot.type = ObjImage;
                    return Ok;
                }
            }
            return Ok;
        }
        case ObjImageAttributes: {
            uint32_t ver, r1, wrap, outside, clamp, r2;
            if (!r.u32(ver) || !r.u32(r1) || !r.u32(wrap) || !r.u32(outside) || !r.u32(clamp) || !r.u32(r2)) return GenericError;
            slot.attr = GpImageAttributes();
            slot.attr.wrap = (INT)wrap; slot.attr.outside = outside; slot.attr.clamp = clamp != 0;
            gp_obj_reg(&slot.attr, GP_KIND_IMGATTR);
            slot.type = ObjImageAttributes;
            return Ok;
        }
        default: return Ok;
        }
    }
    case EmfPlusClear: {
        uint32_t argb;
        if (!r.u32(argb)) return InvalidParameter;
        return A.GraphicsClear(g, argb);
    }
    case EmfPlusFillRects: {
        uint32_t bid, cnt;
        if (!r.u32(bid) || !r.u32(cnt) || cnt > (uint32_t)INT32_MAX) return InvalidParameter;
        bool comp = (flags & 0x4000u) != 0;
        size_t need = 0, rbytes = 0;
        if (!tt::checked_mul((size_t)cnt, (size_t)(comp ? 8u : 16u), &need) || !r.ok(need)) return InvalidParameter;
        GpBrush tmp; bool solid = (flags & 0x8000u) != 0;
        GpBrush *br = resolve_brush(solid, bid, tmp);
        if (!br) return Ok;
        if (!tt::checked_mul((size_t)cnt, sizeof(GpRectF), &rbytes)) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return OutOfMemory; }
        std::unique_ptr<GpRectF[], decltype(&free)> rects(cnt ? (GpRectF *)malloc(rbytes) : nullptr, free);
        if (cnt && !rects) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return OutOfMemory; }
        for (uint32_t i = 0; i < cnt; i++) {
            if (comp) { int16_t x, y, w, h; if (!r.i16(x) || !r.i16(y) || !r.i16(w) || !r.i16(h)) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return InvalidParameter; } rects[i] = { (REAL)x, (REAL)y, (REAL)w, (REAL)h }; }
            else { if (!r.f32(rects[i].X) || !r.f32(rects[i].Y) || !r.f32(rects[i].Width) || !r.f32(rects[i].Height)) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return InvalidParameter; } }
        }
        GpStatus st = A.FillRectangles(g, br, rects.get(), (INT)cnt);
        if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH);
        return st;
    }
    case EmfPlusDrawRects: {
        UINT pid = flags & 0x3fu; uint32_t cnt;
        if (!r.u32(cnt) || cnt > (uint32_t)INT32_MAX || pc.objs[pid].type != ObjPen) return Ok;
        bool comp = (flags & 0x4000u) != 0;
        size_t need = 0, rbytes = 0;
        if (!tt::checked_mul((size_t)cnt, (size_t)(comp ? 8u : 16u), &need) || !r.ok(need)) return InvalidParameter;
        if (!tt::checked_mul((size_t)cnt, sizeof(GpRectF), &rbytes)) return OutOfMemory;
        std::unique_ptr<GpRectF[], decltype(&free)> rects(cnt ? (GpRectF *)malloc(rbytes) : nullptr, free);
        if (cnt && !rects) return OutOfMemory;
        for (uint32_t i = 0; i < cnt; i++) {
            if (comp) { int16_t x, y, w, h; if (!r.i16(x) || !r.i16(y) || !r.i16(w) || !r.i16(h)) return InvalidParameter; rects[i] = { (REAL)x, (REAL)y, (REAL)w, (REAL)h }; }
            else { if (!r.f32(rects[i].X) || !r.f32(rects[i].Y) || !r.f32(rects[i].Width) || !r.f32(rects[i].Height)) return InvalidParameter; }
        }
        return A.DrawRectangles(g, &pc.objs[pid].pen, rects.get(), (INT)cnt);
    }
    case EmfPlusFillEllipse: {
        uint32_t bid;
        if (!r.u32(bid)) return InvalidParameter;
        GpBrush tmp; bool solid = (flags & 0x8000u) != 0;
        GpBrush *br = resolve_brush(solid, bid, tmp);
        if (!br) return Ok;
        GpRectF rc;
        if (flags & 0x4000u) { int16_t x, y, w, h; if (!r.i16(x) || !r.i16(y) || !r.i16(w) || !r.i16(h)) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return InvalidParameter; } rc = { (REAL)x, (REAL)y, (REAL)w, (REAL)h }; }
        else { if (!r.f32(rc.X) || !r.f32(rc.Y) || !r.f32(rc.Width) || !r.f32(rc.Height)) { if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH); return InvalidParameter; } }
        GpStatus st = A.FillEllipse(g, br, rc.X, rc.Y, rc.Width, rc.Height);
        if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH);
        return st;
    }
    case EmfPlusDrawEllipse: {
        UINT pid = flags & 0x3fu;
        if (pc.objs[pid].type != ObjPen) return Ok;
        GpRectF rc;
        if (flags & 0x4000u) { int16_t x, y, w, h; if (!r.i16(x) || !r.i16(y) || !r.i16(w) || !r.i16(h)) return InvalidParameter; rc = { (REAL)x, (REAL)y, (REAL)w, (REAL)h }; }
        else { if (!r.f32(rc.X) || !r.f32(rc.Y) || !r.f32(rc.Width) || !r.f32(rc.Height)) return InvalidParameter; }
        return A.DrawEllipse(g, &pc.objs[pid].pen, rc.X, rc.Y, rc.Width, rc.Height);
    }
    case EmfPlusDrawLines: {
        UINT pid = flags & 0x3fu; uint32_t cnt;
        if (!r.u32(cnt) || cnt < 2 || cnt > (uint32_t)INT32_MAX || pc.objs[pid].type != ObjPen) return Ok;
        bool comp = (flags & 0x4000u) != 0;
        size_t need = 0, pbytes = 0;
        if (!tt::checked_mul((size_t)cnt, (size_t)(comp ? 4u : 8u), &need) || !r.ok(need)) return InvalidParameter;
        if (!tt::checked_mul((size_t)cnt, sizeof(GpPointF), &pbytes)) return OutOfMemory;
        std::unique_ptr<GpPointF[], decltype(&free)> pts((GpPointF *)malloc(pbytes), free);
        if (!pts) return OutOfMemory;
        for (uint32_t i = 0; i < cnt; i++) {
            if (comp) { int16_t x, y; if (!r.i16(x) || !r.i16(y)) return InvalidParameter; pts[i] = { (REAL)x, (REAL)y }; }
            else { if (!r.f32(pts[i].X) || !r.f32(pts[i].Y)) return InvalidParameter; }
        }
        return A.DrawLines(g, &pc.objs[pid].pen, pts.get(), (INT)cnt);
    }
    case EmfPlusFillPath: {
        UINT path_id = flags & 0x3fu; uint32_t bid;
        if (!r.u32(bid) || pc.objs[path_id].type != ObjPath) return Ok;
        GpBrush tmp; bool solid = (flags & 0x8000u) != 0;
        GpBrush *br = resolve_brush(solid, bid, tmp);
        if (!br) return Ok;
        GpStatus st = A.FillPath(g, br, &pc.objs[path_id].path);
        if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH);
        return st;
    }
    case EmfPlusDrawPath: {
        UINT path_id = flags & 0x3fu; uint32_t pen_id;
        if (!r.u32(pen_id) || pen_id >= 64 || pc.objs[path_id].type != ObjPath || pc.objs[pen_id].type != ObjPen) return Ok;
        return A.DrawPath(g, &pc.objs[pen_id].pen, &pc.objs[path_id].path);
    }
    case EmfPlusFillRegion: {
        UINT rgn_id = flags & 0x3fu; uint32_t bid;
        if (!r.u32(bid) || pc.objs[rgn_id].type != ObjRegion) return Ok;
        GpBrush tmp; bool solid = (flags & 0x8000u) != 0;
        GpBrush *br = resolve_brush(solid, bid, tmp);
        if (!br) return Ok;
        GpStatus st = A.FillRegion(g, br, &pc.objs[rgn_id].rgn);
        if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH);
        return st;
    }
    case EmfPlusDrawImage: {
        UINT iid = flags & 0x3fu; uint32_t aid, sunit; GpRectF sr, dr;
        if (!r.u32(aid) || !r.u32(sunit) || !r.f32(sr.X) || !r.f32(sr.Y) || !r.f32(sr.Width) || !r.f32(sr.Height)) return InvalidParameter;
        if (flags & 0x4000u) { int16_t x, y, w, h; if (!r.i16(x) || !r.i16(y) || !r.i16(w) || !r.i16(h)) return InvalidParameter; dr = { (REAL)x, (REAL)y, (REAL)w, (REAL)h }; }
        else { if (!r.f32(dr.X) || !r.f32(dr.Y) || !r.f32(dr.Width) || !r.f32(dr.Height)) return InvalidParameter; }
        if (pc.objs[iid].type != ObjImage || !pc.objs[iid].img) return Ok;
        const GpImageAttributes *ia = (aid < 64 && pc.objs[aid].type == ObjImageAttributes) ? &pc.objs[aid].attr : nullptr;
        GpPointF dp[3] = { { dr.X, dr.Y }, { dr.X + dr.Width, dr.Y }, { dr.X, dr.Y + dr.Height } };
        return A.DrawImagePointsRect(g, pc.objs[iid].img, dp, 3, sr.X, sr.Y, sr.Width, sr.Height, (INT)sunit, ia, nullptr, nullptr);
    }
    case EmfPlusDrawImagePoints: {
        UINT iid = flags & 0x3fu; uint32_t aid, sunit, cnt; GpRectF sr;
        if (!r.u32(aid) || !r.u32(sunit) || !r.f32(sr.X) || !r.f32(sr.Y) || !r.f32(sr.Width) || !r.f32(sr.Height) || !r.u32(cnt) || cnt != 3) return InvalidParameter;
        GpPointF dp[3];
        for (int i = 0; i < 3; i++) {
            if (flags & 0x4000u) { int16_t x, y; if (!r.i16(x) || !r.i16(y)) return InvalidParameter; dp[i] = { (REAL)x, (REAL)y }; }
            else { if (!r.f32(dp[i].X) || !r.f32(dp[i].Y)) return InvalidParameter; }
        }
        if (pc.objs[iid].type != ObjImage || !pc.objs[iid].img) return Ok;
        const GpImageAttributes *ia = (aid < 64 && pc.objs[aid].type == ObjImageAttributes) ? &pc.objs[aid].attr : nullptr;
        return A.DrawImagePointsRect(g, pc.objs[iid].img, dp, 3, sr.X, sr.Y, sr.Width, sr.Height, (INT)sunit, ia, nullptr, nullptr);
    }
    case EmfPlusDrawDriverString: {
        UINT fid = flags & 0x3fu; uint32_t bid, opt, mat_pres, cnt;
        size_t gbytes = 0, pbytes = 0, need = 0;
        if (!r.u32(bid) || !r.u32(opt) || !r.u32(mat_pres) || !r.u32(cnt) || cnt > (uint32_t)INT32_MAX ||
            !tt::checked_mul((size_t)cnt, sizeof(WORD), &gbytes) ||
            !tt::checked_mul((size_t)cnt, sizeof(GpPointF), &pbytes) ||
            !tt::checked_add(gbytes, (size_t)((cnt & 1u) ? 2u : 0u), &need) ||
            !tt::checked_add(need, pbytes, &need) ||
            !tt::checked_add(need, (size_t)(mat_pres ? 24u : 0u), &need) ||
            !r.ok(need))
            return InvalidParameter;
        if (pc.objs[fid].type != ObjFont || !pc.objs[fid].font) return Ok;
        std::unique_ptr<WORD[], decltype(&free)> glyphs(cnt ? (WORD *)malloc(gbytes) : nullptr, free);
        std::unique_ptr<GpPointF[], decltype(&free)> pos(cnt ? (GpPointF *)malloc(pbytes) : nullptr, free);
        if (cnt && (!glyphs || !pos)) return OutOfMemory;
        for (uint32_t i = 0; i < cnt; i++) { uint16_t ch; if (!r.u16(ch)) return InvalidParameter; glyphs[i] = ch; }
        if (cnt & 1) r.skip(2);
        for (uint32_t i = 0; i < cnt; i++) if (!r.f32(pos[i].X) || !r.f32(pos[i].Y)) return InvalidParameter;
        GpMatrix mat; const GpMatrix *pm = nullptr;
        if (mat_pres) { for (int i = 0; i < 6; i++) if (!r.f32(mat.m[i])) return InvalidParameter; gp_obj_reg(&mat, GP_KIND_MATRIX); pm = &mat; }
        GpBrush tmp; bool solid = (flags & 0x8000u) != 0;
        GpBrush *br = resolve_brush(solid, bid, tmp);
        if (!br) { if (pm) gp_obj_unreg(&mat, GP_KIND_MATRIX); return Ok; }
        GpStatus st = A.DrawDriverString(g, glyphs.get(), (INT)cnt, pc.objs[fid].font, br, pos.get(), (INT)(opt & ~4u /* positions already expanded */), pm);
        if (pm) gp_obj_unreg(&mat, GP_KIND_MATRIX);
        if (solid) gp_obj_unreg(&tmp, GP_KIND_BRUSH);
        return st;
    }
    case EmfPlusSetPageTransform: {
        REAL sc; if (!r.f32(sc)) return InvalidParameter;
        INT unit = (INT)(flags & 0xffu);
        if (unit >= UnitDisplay && unit <= UnitMillimeter) A.SetPageUnit(g, unit);
        if (sc > 0) A.SetPageScale(g, sc);
        return Ok;
    }
    case EmfPlusSetWorldTransform: {
        GpMatrix m2; for (int i = 0; i < 6; i++) if (!r.f32(m2.m[i])) return InvalidParameter;
        return A.SetWorldTransform(g, &m2);
    }
    case EmfPlusResetWorldTransform: return A.ResetWorldTransform(g);
    case EmfPlusMultiplyWorldTransform: {
        GpMatrix m2; for (int i = 0; i < 6; i++) if (!r.f32(m2.m[i])) return InvalidParameter;
        gp_obj_reg(&m2, GP_KIND_MATRIX);
        GpStatus st = A.MultiplyWorldTransform(g, &m2, (flags & 0x2000u) ? MatrixOrderAppend : MatrixOrderPrepend);
        gp_obj_unreg(&m2, GP_KIND_MATRIX);
        return st;
    }
    case EmfPlusTranslateWorldTransform: {
        REAL dx, dy; if (!r.f32(dx) || !r.f32(dy)) return InvalidParameter;
        return A.TranslateWorldTransform(g, dx, dy, (flags & 0x2000u) ? MatrixOrderAppend : MatrixOrderPrepend);
    }
    case EmfPlusScaleWorldTransform: {
        REAL sx, sy; if (!r.f32(sx) || !r.f32(sy)) return InvalidParameter;
        return A.ScaleWorldTransform(g, sx, sy, (flags & 0x2000u) ? MatrixOrderAppend : MatrixOrderPrepend);
    }
    case EmfPlusRotateWorldTransform: {
        REAL a; if (!r.f32(a)) return InvalidParameter;
        return A.RotateWorldTransform(g, a, (flags & 0x2000u) ? MatrixOrderAppend : MatrixOrderPrepend);
    }
    case EmfPlusSave: {
        uint32_t idx; if (!r.u32(idx)) return InvalidParameter;
        UINT tok = 0; A.SaveGraphics(g, &tok);
        pc.state_map.push_back({ idx, tok });
        return Ok;
    }
    case EmfPlusRestore: {
        uint32_t idx; if (!r.u32(idx)) return InvalidParameter;
        for (size_t i = pc.state_map.size(); i-- > 0;)
            if (pc.state_map[i].first == idx) { A.RestoreGraphics(g, pc.state_map[i].second); pc.state_map.resize(i); break; }
        return Ok;
    }
    case EmfPlusBeginContainerNoParams: {
        uint32_t idx; if (!r.u32(idx)) return InvalidParameter;
        UINT tok = 0; A.BeginContainer2(g, &tok);
        pc.state_map.push_back({ idx, tok });
        return Ok;
    }
    case EmfPlusBeginContainer: {
        GpRectF dr, sr; uint32_t idx;
        if (!r.f32(dr.X) || !r.f32(dr.Y) || !r.f32(dr.Width) || !r.f32(dr.Height) ||
            !r.f32(sr.X) || !r.f32(sr.Y) || !r.f32(sr.Width) || !r.f32(sr.Height) || !r.u32(idx)) return InvalidParameter;
        UINT tok = 0; A.BeginContainer(g, &dr, &sr, (INT)(flags & 0xffu), &tok);
        pc.state_map.push_back({ idx, tok });
        return Ok;
    }
    case EmfPlusEndContainer: {
        uint32_t idx; if (!r.u32(idx)) return InvalidParameter;
        for (size_t i = pc.state_map.size(); i-- > 0;)
            if (pc.state_map[i].first == idx) { A.EndContainer(g, pc.state_map[i].second); pc.state_map.resize(i); break; }
        return Ok;
    }
    case EmfPlusResetClip: return A.ResetClip(g);
    case EmfPlusSetClipRect: {
        GpRectF rc; if (!r.f32(rc.X) || !r.f32(rc.Y) || !r.f32(rc.Width) || !r.f32(rc.Height)) return InvalidParameter;
        return A.SetClipRect(g, rc.X, rc.Y, rc.Width, rc.Height, (INT)((flags >> 8) & 0xfu));
    }
    case EmfPlusSetClipPath: {
        UINT pid = flags & 0x3fu;
        if (pc.objs[pid].type != ObjPath) return Ok;
        return A.SetClipPath(g, &pc.objs[pid].path, (INT)((flags >> 8) & 0xfu));
    }
    case EmfPlusSetClipRegion: {
        UINT rid = flags & 0x3fu;
        if (pc.objs[rid].type != ObjRegion) return Ok;
        return A.SetClipRegion(g, &pc.objs[rid].rgn, (INT)((flags >> 8) & 0xfu));
    }
    case EmfPlusOffsetClip: {
        REAL dx, dy; if (!r.f32(dx) || !r.f32(dy)) return InvalidParameter;
        return A.TranslateClip(g, dx, dy);
    }
    case EmfPlusSetRenderingOrigin: {
        int32_t x, y; if (!r.i32(x) || !r.i32(y)) return InvalidParameter;
        return A.SetRenderingOrigin(g, x, y);
    }
    case EmfPlusSetAntiAliasMode: return A.SetSmoothingMode(g, (INT)((flags >> 1) & 0x7fu));
    case EmfPlusSetTextRenderingHint: return A.SetTextRenderingHint(g, (INT)(flags & 0xffu));
    case EmfPlusSetTextContrast: return A.SetTextContrast(g, flags & 0xffu);
    case EmfPlusSetInterpolationMode: return A.SetInterpolationMode(g, (INT)(flags & 0xffu));
    case EmfPlusSetPixelOffsetMode: return A.SetPixelOffsetMode(g, (INT)(flags & 0xffu));
    case EmfPlusSetCompositingMode: return A.SetCompositingMode(g, (INT)(flags & 0xffu));
    case EmfPlusSetCompositingQuality: return A.SetCompositingQuality(g, (INT)(flags & 0xffu));
    default: return Ok;
    }
}
}

/* ================================================================== recording hooks (gdiplus_draw.h) */
namespace gp {
bool meta_is_recording(const GpGraphics *g) { return g && g->bmp && g->bmp->meta && g->bmp->meta->recording; }
bool meta_is_emfplus(const GpGraphics *g) { return meta_is_recording(g) && g->bmp->meta->emf_type != EmfTypeEmfOnly; }
HDC meta_get_dc(GpGraphics *g)
{
    if (!meta_is_recording(g)) return nullptr;
    GpMeta *m = g->bmp->meta;
    if (m->emf_type != EmfTypeEmfOnly) emit_ep(m, EmfPlusGetDC, 0, nullptr, 0);
    return m->rec_dc;
}
bool meta_is_rec_dc(const GpGraphics *g, HDC dc) { return meta_is_recording(g) && dc && dc == g->bmp->meta->rec_dc; }

void meta_rec_clear(GpGraphics *g, ARGB c)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) return;
    Buf b; b.u32(c);
    emit_ep(m, EmfPlusClear, 0, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_fill_rects(GpGraphics *g, const GpBrush *br, const GpRectF *r, INT n)
{
    GpMeta *m = g->bmp->meta;
    for (INT i = 0; i < n; i++) grow_auto_bounds(m, g, r[i].X, r[i].Y, r[i].X + r[i].Width, r[i].Y + r[i].Height);
    if (m->emf_type == EmfTypeEmfOnly) {
        if (m->rec_dc && br && n > 0) {
            const Gdi &gd = gdi();
            DWORD argb = br->type == BrushTypeSolidColor ? br->color : 0xFF000000u;
            DWORD cref = ((argb >> 16) & 0xFFu) | (argb & 0xFF00u) | ((argb & 0xFFu) << 16);
            HANDLE hb = gd.CreateSolidBrush(cref);
            if (hb) {
                HANDLE ob = gd.SelectObject(m->rec_dc, hb);
                for (INT i = 0; i < n; i++) {
                    int x = (int)clamp_round_long(r[i].X), y = (int)clamp_round_long(r[i].Y);
                    int w = (int)clamp_round_long(r[i].Width), h = (int)clamp_round_long(r[i].Height);
                    if (w > 0 && h > 0) gd.PatBlt(m->rec_dc, x, y, w, h, 0x00F00021u /* PATCOPY */);
                }
                gd.SelectObject(m->rec_dc, ob);
                gd.DeleteObject(hb);
            }
        }
        return;
    }
    bool solid = br->type == BrushTypeSolidColor;
    UINT bid = solid ? br->color : emit_obj_brush(m, *br);
    bool comp = true;
    for (INT i = 0; i < n; i++) if (!rect_fits_i16(r[i])) { comp = false; break; }
    WORD fl = (WORD)((solid ? 0x8000u : 0u) | (comp ? 0x4000u : 0u));
    Buf b; b.u32(bid); b.u32((uint32_t)n);
    for (INT i = 0; i < n; i++) {
        if (comp) { b.i16((int16_t)r[i].X); b.i16((int16_t)r[i].Y); b.i16((int16_t)r[i].Width); b.i16((int16_t)r[i].Height); }
        else { b.f32(r[i].X); b.f32(r[i].Y); b.f32(r[i].Width); b.f32(r[i].Height); }
    }
    emit_ep(m, EmfPlusFillRects, fl, b.v.data(), (UINT)b.v.size());
}
void meta_rec_draw_rects(GpGraphics *g, const GpPen *pen, const GpRectF *r, INT n)
{
    GpMeta *m = g->bmp->meta;
    for (INT i = 0; i < n; i++) grow_auto_bounds(m, g, r[i].X, r[i].Y, r[i].X + r[i].Width, r[i].Y + r[i].Height);
    if (m->emf_type == EmfTypeEmfOnly) return;
    UINT pid = emit_obj_pen(m, *pen);
    bool comp = true;
    for (INT i = 0; i < n; i++) if (!rect_fits_i16(r[i])) { comp = false; break; }
    WORD fl = (WORD)(pid | (comp ? 0x4000u : 0u));
    Buf b; b.u32((uint32_t)n);
    for (INT i = 0; i < n; i++) {
        if (comp) { b.i16((int16_t)r[i].X); b.i16((int16_t)r[i].Y); b.i16((int16_t)r[i].Width); b.i16((int16_t)r[i].Height); }
        else { b.f32(r[i].X); b.f32(r[i].Y); b.f32(r[i].Width); b.f32(r[i].Height); }
    }
    emit_ep(m, EmfPlusDrawRects, fl, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_fill_ellipse(GpGraphics *g, const GpBrush *br, REAL x, REAL y, REAL w, REAL h)
{
    GpMeta *m = g->bmp->meta;
    grow_auto_bounds(m, g, x, y, x + w, y + h);
    if (m->emf_type == EmfTypeEmfOnly) return;
    bool solid = br->type == BrushTypeSolidColor;
    UINT bid = solid ? br->color : emit_obj_brush(m, *br);
    GpRectF r = { x, y, w, h };
    bool comp = rect_fits_i16(r);
    WORD fl = (WORD)((solid ? 0x8000u : 0u) | (comp ? 0x4000u : 0u));
    Buf b; b.u32(bid);
    if (comp) { b.i16((int16_t)x); b.i16((int16_t)y); b.i16((int16_t)w); b.i16((int16_t)h); }
    else { b.f32(x); b.f32(y); b.f32(w); b.f32(h); }
    emit_ep(m, EmfPlusFillEllipse, fl, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_draw_ellipse(GpGraphics *g, const GpPen *pen, REAL x, REAL y, REAL w, REAL h)
{
    GpMeta *m = g->bmp->meta;
    grow_auto_bounds(m, g, x, y, x + w, y + h);
    if (m->emf_type == EmfTypeEmfOnly) return;
    UINT pid = emit_obj_pen(m, *pen);
    GpRectF r = { x, y, w, h };
    bool comp = rect_fits_i16(r);
    WORD fl = (WORD)(pid | (comp ? 0x4000u : 0u));
    Buf b;
    if (comp) { b.i16((int16_t)x); b.i16((int16_t)y); b.i16((int16_t)w); b.i16((int16_t)h); }
    else { b.f32(x); b.f32(y); b.f32(w); b.f32(h); }
    emit_ep(m, EmfPlusDrawEllipse, fl, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_draw_lines(GpGraphics *g, const GpPen *pen, const GpPointF *pts, INT n)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) {
        const Gdi &gd = gdi();
        HDC dc = m->rec_dc;
        gd.SaveDC(dc);
        gd.SetICMMode(dc, 1);
        gd.SetMiterLimit(dc, pen->miter_limit, nullptr);
        gd.SetGraphicsMode(dc, 2 /* GM_ADVANCED */);
        XFORM_ id = { 1, 0, 0, 1, 0, 0 };
        gd.ModifyWorldTransform(dc, &id, 2 /* MWT_LEFTMULTIPLY */);
        DWORD c = ((pen->brush.color >> 16) & 0xff) | (pen->brush.color & 0xff00) | ((pen->brush.color & 0xff) << 16);
        LOGBRUSH_ lb = { 0 /* BS_SOLID */, c, 0 };
        DWORD pw = (isfinite(pen->width) && pen->width > 1.0f) ? (pen->width >= 1000000.0f ? 1000000u : (DWORD)lrintf(pen->width)) : 1u;
        HANDLE hp = gd.ExtCreatePen(0x10000 /* PS_GEOMETRIC */ | 0 /* PS_SOLID */, pw, &lb, 0, nullptr);
        HANDLE op = gd.SelectObject(dc, hp);
        HANDLE ob = gd.SelectObject(dc, gd.GetStockObject(5 /* NULL_BRUSH */));
        size_t ip_bytes = 0;
        if (n > 0 && tt::checked_mul((size_t)n, sizeof(POINT_), &ip_bytes)) {
            std::unique_ptr<POINT_[], decltype(&free)> ip((POINT_ *)malloc(ip_bytes), free);
            if (ip) {
                for (INT i = 0; i < n; i++) ip[(size_t)i] = { clamp_round_long(pts[i].X), clamp_round_long(pts[i].Y) };
                gd.Polyline(dc, ip.get(), n);
            }
        }
        gd.SelectObject(dc, op);
        gd.SelectObject(dc, ob);
        gd.ModifyWorldTransform(dc, &id, 2);
        gd.DeleteObject(hp);
        gd.SetMiterLimit(dc, 10.0f, nullptr);
        gd.RestoreDC(dc, -1);
        return;
    }
    UINT pid = emit_obj_pen(m, *pen);
    bool comp = true;
    for (INT i = 0; i < n; i++) if (!fits_i16(pts[i].X) || !fits_i16(pts[i].Y)) { comp = false; break; }
    WORD fl = (WORD)(pid | (comp ? 0x4000u : 0u));
    Buf b; b.u32((uint32_t)n);
    for (INT i = 0; i < n; i++) {
        if (comp) { b.i16((int16_t)pts[i].X); b.i16((int16_t)pts[i].Y); }
        else { b.f32(pts[i].X); b.f32(pts[i].Y); }
    }
    emit_ep(m, EmfPlusDrawLines, fl, b.v.data(), (UINT)b.v.size());
}
void meta_rec_draw_path(GpGraphics *g, const GpPen *pen, const GpPath *path)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) return;
    UINT pen_id = emit_obj_pen(m, *pen);
    UINT path_id = emit_obj_path(m, *path);
    Buf b; b.u32(pen_id);
    emit_ep(m, EmfPlusDrawPath, (WORD)path_id, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_fill_path(GpGraphics *g, const GpBrush *br, const GpPath *path)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) return;
    UINT path_id = emit_obj_path(m, *path);
    bool solid = br->type == BrushTypeSolidColor;
    UINT bid = solid ? br->color : emit_obj_brush(m, *br);
    Buf b; b.u32(bid);
    emit_ep(m, EmfPlusFillPath, (WORD)(path_id | (solid ? 0x8000u : 0u)), b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_fill_region(GpGraphics *g, const GpBrush *br, const GpRegion *rgn)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) return;
    bool solid = br->type == BrushTypeSolidColor;
    UINT bid = solid ? br->color : emit_obj_brush(m, *br);
    UINT rgn_id = emit_obj_region(m, rgn->t);
    Buf b; b.u32(bid);
    emit_ep(m, EmfPlusFillRegion, (WORD)(rgn_id | (solid ? 0x8000u : 0u)), b.v.data(), (UINT)b.v.size());
}
void meta_rec_draw_image_points(GpGraphics *g, GpImage *img, const GpPointF *pts, INT n, REAL sx, REAL sy, REAL sw, REAL sh, INT src_unit, const GpImageAttributes *ia)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly || n != 3) return;
    UINT iid = 0;
    if (!emit_obj_image(m, img, &iid)) return;
    uint32_t aid = ia ? emit_obj_imgattr(m, *ia) : 0xFFFFFFFFu;
    Buf b;
    b.u32(aid); b.u32((uint32_t)src_unit);
    b.f32(sx); b.f32(sy); b.f32(sw); b.f32(sh);
    b.u32(3);
    for (int i = 0; i < 3; i++) { b.f32(pts[i].X); b.f32(pts[i].Y); }
    emit_ep(m, EmfPlusDrawImagePoints, (WORD)iid, b.v.data(), (UINT)b.v.size());
    emit_downlevel_blt(m);
}
void meta_rec_draw_driver_string(GpGraphics *g, const WORD *text, INT n, const GpFont *font, const GpBrush *brush, const GpPointF *pos, INT flags, const GpMatrix *mat)
{
    GpMeta *m = g->bmp->meta;
    if (m->emf_type == EmfTypeEmfOnly) return;
    UINT fid = emit_obj_font(m, *font);
    bool solid = brush->type == BrushTypeSolidColor;
    UINT bid = solid ? brush->color : emit_obj_brush(m, *brush);
    Buf b;
    b.u32(bid); b.u32((uint32_t)flags); b.u32(mat ? 1u : 0u); b.u32((uint32_t)n);
    for (INT i = 0; i < n; i++) b.u16(text[i]);
    b.pad4();
    for (INT i = 0; i < n; i++) {
        GpPointF p = (flags & 4 /* RealizedAdvance */) ? pos[0] : pos[i];
        b.f32(p.X); b.f32(p.Y);
    }
    if (mat) for (int i = 0; i < 6; i++) b.f32(mat->m[i]);
    emit_ep(m, EmfPlusDrawDriverString, (WORD)(fid | (solid ? 0x8000u : 0u)), b.v.data(), (UINT)b.v.size());
}
void meta_rec_page_transform(GpGraphics *g, INT unit, REAL scale)
{
    Buf b; b.f32(scale);
    emit_ep(g->bmp->meta, EmfPlusSetPageTransform, (WORD)unit, b.v.data(), (UINT)b.v.size());
}
void meta_rec_world_transform(GpGraphics *g, WORD rec_type, INT order, const REAL *data, UINT nfloats)
{
    WORD fl = (order == MatrixOrderAppend && rec_type != EmfPlusSetWorldTransform && rec_type != EmfPlusResetWorldTransform) ? 0x2000u : 0u;
    Buf b;
    for (UINT i = 0; i < nfloats; i++) b.f32(data[i]);
    emit_ep(g->bmp->meta, rec_type, fl, b.v.data(), (UINT)b.v.size());
}
void meta_rec_state(GpGraphics *g, WORD rec_type, UINT state, INT unit, const GpRectF *dst, const GpRectF *src)
{
    Buf b;
    if (rec_type == EmfPlusBeginContainer && dst && src) {
        b.f32(dst->X); b.f32(dst->Y); b.f32(dst->Width); b.f32(dst->Height);
        b.f32(src->X); b.f32(src->Y); b.f32(src->Width); b.f32(src->Height);
    }
    b.u32(state);
    emit_ep(g->bmp->meta, rec_type, (WORD)unit, b.v.data(), (UINT)b.v.size());
}
void meta_rec_clip_rect(GpGraphics *g, const GpRectF *r, INT mode)
{
    Buf b; b.f32(r->X); b.f32(r->Y); b.f32(r->Width); b.f32(r->Height);
    emit_ep(g->bmp->meta, EmfPlusSetClipRect, (WORD)((mode & 0xf) << 8), b.v.data(), (UINT)b.v.size());
}
void meta_rec_clip_path(GpGraphics *g, const GpPath *p, INT mode)
{
    UINT pid = emit_obj_path(g->bmp->meta, *p);
    emit_ep(g->bmp->meta, EmfPlusSetClipPath, (WORD)(pid | ((mode & 0xf) << 8)), nullptr, 0);
}
void meta_rec_clip_region(GpGraphics *g, const GpRegion *r, INT mode)
{
    UINT rid = emit_obj_region(g->bmp->meta, r->t);
    emit_ep(g->bmp->meta, EmfPlusSetClipRegion, (WORD)(rid | ((mode & 0xf) << 8)), nullptr, 0);
}
void meta_rec_reset_clip(GpGraphics *g) { emit_ep(g->bmp->meta, EmfPlusResetClip, 0, nullptr, 0); }
void meta_rec_offset_clip(GpGraphics *g, REAL dx, REAL dy) { Buf b; b.f32(dx); b.f32(dy); emit_ep(g->bmp->meta, EmfPlusOffsetClip, 0, b.v.data(), (UINT)b.v.size()); }
void meta_rec_prop(GpGraphics *g, WORD rec_type, WORD flags, const void *data, UINT sz) { emit_ep(g->bmp->meta, rec_type, flags, data, sz); }
}

/* ================================================================== lifecycle hooks (gdiplus.h) */
GpStatus gp_metafile_from_bytes(const BYTE *p, size_t n, GpBitmap **out) { return from_bytes(p, n, out); }
GpMeta *gp_meta_clone(const GpMeta *m)
{
    GpMeta *c = new (std::nothrow) GpMeta();
    if (!c) return nullptr;
    c->mtype = m->mtype; c->hdr = m->hdr; c->dl_limit = m->dl_limit; c->emf_type = m->emf_type;
    if (m->emf) c->emf = gdi().CopyEnhMetaFileW(m->emf, nullptr);
    return c;
}
void gp_meta_free(GpMeta *m)
{
    if (!m) return;
    if (m->rec_dc) {
        HANDLE h = gdi().CloseEnhMetaFile(m->rec_dc);
        if (h) gdi().DeleteEnhMetaFile(h);
    }
    if (m->emf) gdi().DeleteEnhMetaFile(m->emf);
    IStream_ *ms = m->stream;
    m->stream = nullptr;
    delete m;
    if (ms) { tt::AppCall app; ms->Release(); }
}
void gp_meta_end_recording(GpBitmap *b)
{
    GpMeta *m = b->meta;
    if (!m || !m->recording) return;
    m->recording = false;
    HDC dc = m->rec_dc;
    if (!dc) return;
    const Gdi &g = gdi();
    if (m->emf_type != EmfTypeEmfOnly) emit_ep(m, EmfPlusEndOfFile, 0, nullptr, 0);
    m->rec_dc = nullptr;
    m->emf = g.CloseEnhMetaFile(dc);
    if (!m->emf) return;
    /* Null-frame recording: combine GDI rclBounds with recorded GDI+ auto_bounds and update header rclBounds/rclFrame */
    if (!m->have_frame) {
        UINT n = g.GetEnhMetaFileBits(m->emf, 0, nullptr);
        if (n >= 88) {
            HeapBytes bits(n);
            if (bits.p && g.GetEnhMetaFileBits(m->emf, n, bits.p) == n) {
                RECTL_ gb; memcpy(&gb, bits.p + 8, 16);
                LONG dev[2], mm[2]; memcpy(dev, bits.p + 72, 8); memcpy(mm, bits.p + 80, 8);
                double dpix = (mm[0] > 0 && dev[0] > 0) ? (dev[0] * 25.4 / mm[0]) : 96.0;
                double dpiy = (mm[1] > 0 && dev[1] > 0) ? (dev[1] * 25.4 / mm[1]) : 96.0;
                bool have = (gb.left <= gb.right && gb.top <= gb.bottom);
                double x0 = have ? (double)gb.left : 0, y0 = have ? (double)gb.top : 0;
                double x1 = have ? (double)gb.right + 1.0 : 0, y1 = have ? (double)gb.bottom + 1.0 : 0;
                if (m->has_auto_bounds) {
                    double ax0 = m->auto_bounds.X, ay0 = m->auto_bounds.Y;
                    double ax1 = ax0 + m->auto_bounds.Width, ay1 = ay0 + m->auto_bounds.Height;
                    if (!have) { x0 = ax0; y0 = ay0; x1 = ax1; y1 = ay1; have = true; }
                    else { x0 = std::min(x0, ax0); y0 = std::min(y0, ay0); x1 = std::max(x1, ax1); y1 = std::max(y1, ay1); }
                }
                if (have && x1 > x0 && y1 > y0) {
                    RECTL_ nb = { (LONG)floor(x0), (LONG)floor(y0), (LONG)ceil(x1) - 1, (LONG)ceil(y1) - 1 };
                    RECTL_ nf = { clamp_round_long(x0 * 2540.0 / dpix), clamp_round_long(y0 * 2540.0 / dpiy),
                                  clamp_round_long(x1 * 2540.0 / dpix), clamp_round_long(y1 * 2540.0 / dpiy) };
                    memcpy(bits.p + 8, &nb, 16);
                    memcpy(bits.p + 24, &nf, 16);
                    HANDLE fixed = g.SetEnhMetaFileBits(n, bits.p);
                    if (fixed) { g.DeleteEnhMetaFile(m->emf); m->emf = fixed; }
                }
            }
        }
    }
    MetafileHeader_ h;
    if (emf_header(m->emf, h)) {
        if (m->emf_type == EmfTypeEmfOnly) h.Version = kEmfPlusVer;   /* Win11: recorded EmfOnly GpMetafile keeps 0xdbc0100x */
        m->hdr = h; m->mtype = h.Type;
    }
    /* Resize GpBitmap backing to match closed metafile dimensions (and render pure EMF for DrawImage) */
    const double cap = 64.0 * 1024 * 1024;
    double fw = std::max(m->hdr.Width, 1), fh = std::max(m->hdr.Height, 1), k = fw * fh > cap ? sqrt(cap / (fw * fh)) : 1;
    UINT nw = (UINT)std::min<double>(std::max(fw * k, 1.0), cap);
    UINT nh = (UINT)std::min<double>(std::max(fh * k, 1.0), std::floor(cap / nw));
    size_t bytes = 0;
    if (wic_alloc_size(nw, nh, 4, &bytes)) {
        BYTE *nb = (BYTE *)calloc(1, bytes);
        if (nb) {
            if (m->mtype <= MetafileTypeEmf) render(m->emf, nw, nh, nb, (INT)(nw * 4));
            GpPxBuf *new_own = GpPxBuf::wrap(nb);
            if (new_own) {
                GpPxBuf *old_own = nullptr, *old_pbgra = nullptr;
                {
                    tt::ScopedLock lk(b->pbgra_mu);
                    old_own = b->own_buf; old_pbgra = b->pbgra_buf;
                    b->pbgra_buf = nullptr;
                    __atomic_store_n(&b->pbgra_valid, false, __ATOMIC_RELEASE);
                    b->own_buf = new_own; b->bits = new_own->data; b->w = nw; b->h = nh; b->stride = (INT)(nw * 4);
                }
                if (old_own) old_own->release();
                if (old_pbgra) old_pbgra->release();
            }
        }
    }
    b->dpix = (REAL)(m->hdr.DpiX * (b->w / fw));
    b->dpiy = (REAL)(m->hdr.DpiY * (b->h / fh));
    b->flags |= 0x40000;
    b->dirty();
    if (m->stream && m->emf) {
        UINT n = g.GetEnhMetaFileBits(m->emf, 0, nullptr);
        HeapBytes v(n);
        if (n && v.p && g.GetEnhMetaFileBits(m->emf, n, v.p) == n) {
            tt::UnwindUndo buf_undo(v.p, [](void *p) { if (p && !tt_unwind_ending) free(p); });
            (void)tt_istream_write_exact(m->stream, v.p, n);
            buf_undo.end();
        }
    }
}
bool gp_meta_recording(const GpBitmap *b) { return b->meta && b->meta->recording; }
REAL gp_meta_rec_dpix(const GpBitmap *b) { return b->meta ? b->meta->rec_dpix : b->dpix; }
REAL gp_meta_rec_dpiy(const GpBitmap *b) { return b->meta ? b->meta->rec_dpiy : b->dpiy; }
bool gp_meta_bounds(const GpImage *img, GpRectF *r)
{
    if (!img || img->type != ImageTypeMetafile || !((const GpBitmap *)img)->meta) return false;
    const GpMeta *m = ((const GpBitmap *)img)->meta;
    if (m->recording) { *r = GpRectF{ 0.0f, 0.0f, 1.0f, 1.0f }; return true; }
    const MetafileHeader_ &h = m->hdr;
    *r = GpRectF{ (REAL)h.X, (REAL)h.Y, (REAL)h.Width, (REAL)h.Height };
    return true;
}

/* ================================================================== creation */
static WINAPI GpStatus tt_GdipCreateMetafileFromEmf(HANDLE emf, BOOL del, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    if (!emf) return InvalidParameter;
    HANDLE own = del ? emf : gdi().CopyEnhMetaFileW(emf, nullptr);
    if (!own) return GenericError;
    GpStatus st = from_emf(own, out);
    if (st != Ok && !del) gdi().DeleteEnhMetaFile(own);
    return st;
}
static WINAPI GpStatus tt_GdipCreateMetafileFromWmf(HANDLE wmf, BOOL del, const WmfPlaceable_ *pl, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    WmfPlaceable_ pl_snap;
    const WmfPlaceable_ *pl_use = nullptr;
    if (pl) {
        if (!tt_peek_copy(&pl_snap, pl, sizeof(pl_snap))) return InvalidParameter;
        pl_use = &pl_snap;
    }
    if (!wmf) return InvalidParameter;
    UINT n = gdi().GetMetaFileBitsEx(wmf, 0, nullptr);
    if (!n) return GenericError;
    HeapBytes v(n);
    if (!v.p) return OutOfMemory;
    gdi().GetMetaFileBitsEx(wmf, n, v.p);
    GpStatus st = from_wmf_bits(v.p, n, pl_use, out);
    if (st == Ok && del) gdi().DeleteMetaFile(wmf);
    return st;
}
static WINAPI GpStatus tt_GdipCreateMetafileFromWmfFile(const WCHAR *file, const WmfPlaceable_ *pl, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    WmfPlaceable_ pl_snap;
    const WmfPlaceable_ *pl_use = nullptr;
    if (pl) {
        if (!tt_peek_copy(&pl_snap, pl, sizeof(pl_snap))) return InvalidParameter;
        pl_use = &pl_snap;
    }
    if (!file) return InvalidParameter;
    wic_buf v;
    if (GpStatus st = read_file(file, v)) return st;
    if (v.n >= 88 && v.p[0] == 1 && !v.p[1] && !v.p[2] && !v.p[3] && !memcmp(v.p + 40, " EMF", 4))
        return from_bytes(v.p, v.n, out);
    if (v.n >= 22 && v.p[0] == 0xd7 && v.p[1] == 0xcd && v.p[2] == 0xc6 && v.p[3] == 0x9a) {
        WmfPlaceable_ fpl; memcpy(&fpl, v.p, sizeof fpl);
        return from_wmf_bits(v.p + 22, (UINT)(v.n - 22), pl_use ? pl_use : &fpl, out);
    }
    return from_wmf_bits(v.p, (UINT)v.n, pl_use, out);
}
static WINAPI GpStatus tt_GdipCreateMetafileFromFile(const WCHAR *file, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!file) return InvalidParameter;
    wic_buf v;
    if (GpStatus st = read_file(file, v)) return st;
    return from_bytes(v.p, v.n, out);
}
static WINAPI GpStatus tt_GdipCreateMetafileFromStream(IStream_ *s, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!s) return InvalidParameter;
    tt::TryBuf v;
    if (GpStatus st = read_stream(s, v)) return st;
    GpBitmap *res = nullptr;
    GpStatus st = from_bytes(v.bytes(), v.size(), &res);
    if (st != Ok) return st;
    if (!tt_poke(out, res)) { gp_bitmap_destroy(res); return InvalidParameter; }
    return Ok;
}

/* ================================================================== recording */
static GpStatus record(const WCHAR *file, IStream_ *stream, HDC ref, INT type, const GpRectF *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (fr && !tt_mem_readable(fr, sizeof(*fr))) return InvalidParameter;
    GpRectF fr_val = {};
    if (fr) memcpy(&fr_val, fr, sizeof(fr_val));
    if (stream && !tt_probe_com_iface(stream, 14, true)) return InvalidParameter;
    if (!ref || type < EmfTypeEmfOnly || type > EmfTypeEmfPlusDual) return InvalidParameter;
    const Gdi &g = gdi();
    INT hres = g.GetDeviceCaps(ref, 8), vres = g.GetDeviceCaps(ref, 10), hmm = g.GetDeviceCaps(ref, 4), vmm = g.GetDeviceCaps(ref, 6);
    INT lpx = g.GetDeviceCaps(ref, 88 /* LOGPIXELSX */), lpy = g.GetDeviceCaps(ref, 90 /* LOGPIXELSY */);
    INT tech = g.GetDeviceCaps(ref, 2 /* TECHNOLOGY */);
    REAL dpix = hmm > 0 ? hres * 25.4f / hmm : 96, dpiy = vmm > 0 ? vres * 25.4f / vmm : 96;
    RECTL_ frame = {};
    if (fr) {
        REAL fx, fy;
        switch (unit) {
        case FramePixel: fx = 2540 / dpix; fy = 2540 / dpiy; break;
        case FramePoint: fx = fy = 2540.f / 72; break;
        case FrameInch: fx = fy = 2540; break;
        case FrameDocument: fx = fy = 2540.f / 300; break;
        case FrameMillimeter: fx = fy = 100; break;
        case FrameGdi: fx = fy = 1; break;
        default: return InvalidParameter;
        }
        if (!isfinite(fr_val.X) || !isfinite(fr_val.Y) || !isfinite(fr_val.Width) || !isfinite(fr_val.Height))
            return GenericError;
        frame = RECTL_{ clamp_round_long((double)fr_val.X * fx), clamp_round_long((double)fr_val.Y * fy),
                        clamp_round_long(((double)fr_val.X + fr_val.Width) * fx), clamp_round_long(((double)fr_val.Y + fr_val.Height) * fy) };
        if (frame.right <= frame.left || frame.bottom <= frame.top) return GenericError;
    }
    UINT mtype = (type == EmfTypeEmfPlusOnly) ? MetafileTypeEmfPlusOnly : (type == EmfTypeEmfPlusDual) ? MetafileTypeEmfPlusDual : MetafileTypeEmf;
    bool is_disp = (tech != 2 /* DT_RASPRINTER */);
    MetafileHeader_ h{};
    h.Type = mtype; h.Version = kEmfPlusVer;
    h.EmfPlusFlags = (type != EmfTypeEmfOnly && is_disp) ? 1u : 0u;
    h.DpiX = dpix; h.DpiY = dpiy;
    h.X = fr ? round_i(frame.left / 2540.0 * dpix) : 0;
    h.Y = fr ? round_i(frame.top / 2540.0 * dpiy) : 0;
    h.Width = fr ? round_i(((double)frame.right - frame.left) / 2540.0 * dpix) : 0;
    h.Height = fr ? round_i(((double)frame.bottom - frame.top) / 2540.0 * dpiy) : 0;
    if (type != EmfTypeEmfOnly) {
        h.EmfPlusHeaderSize = 28;
        h.LogicalDpiX = lpx > 0 ? lpx : 96;
        h.LogicalDpiY = lpy > 0 ? lpy : 96;
    }
    {
        UINT32 iType = 1, nSize = 88, dSig = 0x464D4520, nVer = 0x10000;
        RECTL_ empty_b = { 0, 0, -1, -1 };
        LONG dev[2] = { hres > 0 ? hres : 96, vres > 0 ? vres : 96 };
        LONG mm[2] = { hmm > 0 ? hmm : 25, vmm > 0 ? vmm : 25 };
        memcpy(h.u.Emf + 0, &iType, 4); memcpy(h.u.Emf + 4, &nSize, 4);
        memcpy(h.u.Emf + 8, &empty_b, 16); memcpy(h.u.Emf + 24, &frame, 16);
        memcpy(h.u.Emf + 40, &dSig, 4); memcpy(h.u.Emf + 44, &nVer, 4);
        memcpy(h.u.Emf + 72, dev, 8); memcpy(h.u.Emf + 80, mm, 8);
    }
    GpBitmap *b = nullptr;
    GpStatus st = new_metafile(nullptr, h, mtype, &b);
    if (st != Ok) return st;
    HDC rec_dc = g.CreateEnhMetaFileW(ref, file, fr ? &frame : nullptr, desc);
    if (!rec_dc) { gp_bitmap_destroy(b); return InvalidParameter; }
    GpMeta *m = b->meta;
    m->recording = true; m->emf_type = type; m->have_frame = (fr != nullptr);
    m->rec_dc = rec_dc; m->frame = frame;
    m->rec_dpix = lpx > 0 ? (REAL)lpx : dpix; m->rec_dpiy = lpy > 0 ? (REAL)lpy : dpiy;
    if (stream) {
        tt::UnwindUndo rec_undo(b, [](void *p) { gp_bitmap_destroy((GpBitmap *)p); });
        { tt::AppCall app; stream->AddRef(); }
        m->stream = stream;
    }
    if (type != EmfTypeEmfOnly) {
        Buf hb;
        hb.u32(kEmfPlusVer); hb.u32(is_disp ? 1u : 0u);
        hb.u32((uint32_t)(lpx > 0 ? lpx : 96)); hb.u32((uint32_t)(lpy > 0 ? lpy : 96));
        emit_ep(m, EmfPlusHeader, (type == EmfTypeEmfPlusDual) ? 1u : 0u, hb.v.data(), (UINT)hb.v.size());
    }
    b->flags &= ~0x40000u;
    if (!tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}
static GpRectF rectf(const GpRect *r) { return GpRectF{ (REAL)r->X, (REAL)r->Y, (REAL)r->Width, (REAL)r->Height }; }
static WINAPI GpStatus tt_GdipRecordMetafile(HDC ref, INT type, const GpRectF *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    return record(nullptr, nullptr, ref, type, fr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipRecordMetafileI(HDC ref, INT type, const GpRect *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!ref || !out || !tt_mem_writable(out, sizeof(*out)) || (fr && !tt_mem_readable(fr, sizeof(*fr)))) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpRectF f; if (fr) f = rectf(fr);
    return record(nullptr, nullptr, ref, type, fr ? &f : nullptr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipRecordMetafileFileName(const WCHAR *file, HDC ref, INT type, const GpRectF *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!file) return InvalidParameter;
    return record(file, nullptr, ref, type, fr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipRecordMetafileFileNameI(const WCHAR *file, HDC ref, INT type, const GpRect *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!file || !ref || !out || !tt_mem_writable(out, sizeof(*out)) || (fr && !tt_mem_readable(fr, sizeof(*fr)))) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    *out = nullptr;
    GpRectF f; if (fr) f = rectf(fr);
    return record(file, nullptr, ref, type, fr ? &f : nullptr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipRecordMetafileStream(IStream_ *s, HDC ref, INT type, const GpRectF *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!s) return InvalidParameter;
    return record(nullptr, s, ref, type, fr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipRecordMetafileStreamI(IStream_ *s, HDC ref, INT type, const GpRect *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!s || !ref || !out || !tt_mem_writable(out, sizeof(*out)) || (fr && !tt_mem_readable(fr, sizeof(*fr)))) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    *out = nullptr;
    GpRectF f; if (fr) f = rectf(fr);
    return record(nullptr, s, ref, type, fr ? &f : nullptr, unit, desc, out);
}
static WINAPI GpStatus tt_GdipSetMetafileDownLevelRasterizationLimit(GpImage *img, UINT dpi)
{
    if (dpi == 0) dpi = 96;
    GpMeta *m = meta_of(img);
    if (!m || dpi < 10) return InvalidParameter;
    if (!m->recording) return WrongState;
    m->dl_limit = dpi;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetMetafileDownLevelRasterizationLimit(GpImage *img, UINT *dpi)
{
    GpMeta *m = meta_of(img);
    if (!m || !dpi) return InvalidParameter;
    if (!m->recording) return WrongState;
    return tt_probe_poke_copy(dpi, &m->dl_limit, sizeof m->dl_limit) ? Ok : InvalidParameter;
}

/* ================================================================== headers and handles */
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromMetafile(GpImage *img, MetafileHeader_ *h)
{
    GpMeta *m = meta_of(img);
    if (!m || !h) return InvalidParameter;
    return tt_probe_poke_copy(h, &m->hdr, sizeof m->hdr) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromEmf(HANDLE emf, MetafileHeader_ *h)
{
    if (!emf || !h) return InvalidParameter;
    MetafileHeader_ hdr{};
    if (!emf_header(emf, hdr)) return InvalidParameter;
    return tt_probe_poke_copy(h, &hdr, sizeof hdr) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromWmf(HANDLE wmf, const WmfPlaceable_ *pl, MetafileHeader_ *h)
{
    if (!wmf || !pl || !h || !tt_mem_writable(h, sizeof(*h))) return InvalidParameter;
    if (!gp_initialized()) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromWmf(wmf, FALSE, pl, &b);
    if (st != Ok) return st;
    MetafileHeader_ hdr = b->meta->hdr;
    gp_bitmap_destroy(b);
    return tt_probe_poke_copy(h, &hdr, sizeof hdr) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromFile(const WCHAR *file, MetafileHeader_ *h)
{
    if (!file || !h || !tt_mem_writable(h, sizeof(*h))) return InvalidParameter;
    if (!gp_initialized()) { tt_set_last_error(3); return InvalidParameter; }
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromFile(file, &b);
    if (st != Ok) return st;
    MetafileHeader_ hdr = b->meta->hdr;
    gp_bitmap_destroy(b);
    return tt_probe_poke_copy(h, &hdr, sizeof hdr) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromStream(IStream_ *s, MetafileHeader_ *h)
{
    if (!s || !h || !tt_mem_writable(h, sizeof(*h))) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromStream(s, &b);
    if (st != Ok) return st;
    MetafileHeader_ hdr = b->meta->hdr;
    gp_bitmap_destroy(b);
    if (!tt_mem_writable(h, sizeof(*h)) || !tt_poke_copy(h, &hdr, sizeof(*h))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetHemfFromMetafile(GpImage *img, HANDLE *out)
{
    GpMeta *m = meta_of(img);
    if (!m || !out || !m->emf) return InvalidParameter;
    HANDLE emf = m->emf;
    if (!tt_probe_poke_copy(out, &emf, sizeof emf)) return InvalidParameter;
    m->emf = nullptr;
    return Ok;
}
static WINAPI UINT tt_GdipEmfToWmfBits(HANDLE emf, UINT size, BYTE *out, INT mapmode, INT flags)
{
    if (!emf) return 0;
    DWORD prev = tt_get_last_error();
    const Gdi &g = gdi();
    UINT n = g.GetWinMetaFileBits(emf, 0, nullptr, mapmode, nullptr);
    if (!n) { tt_set_last_error(prev); return 0; }
    bool pl = flags & 2;
    if (pl && n > UINT32_MAX - 22u) return 0;
    UINT total = n + (pl ? 22u : 0u);
    if (!out) return total;
    if (size < total || !tt_mem_writable(out, total)) return 0;
    if (g.GetWinMetaFileBits(emf, n, out + (pl ? 22 : 0), mapmode, nullptr) != n) return 0;
    if (pl) {
        BYTE eh[88];
        g.GetEnhMetaFileHeader(emf, sizeof eh, eh);
        RECTL_ fr; memcpy(&fr, eh + 24, 16);
        WmfPlaceable_ p{};
        p.Key = 0x9ac6cdd7; p.Inch = 1440;
        p.Left = (short)((int64_t)fr.left * 1440 / 2540); p.Top = (short)((int64_t)fr.top * 1440 / 2540);
        p.Right = (short)((int64_t)fr.right * 1440 / 2540); p.Bottom = (short)((int64_t)fr.bottom * 1440 / 2540);
        const WORD *w = (const WORD *)&p;
        WORD sum = 0;
        for (int i = 0; i < 10; i++) sum ^= w[i];
        p.Checksum = (short)sum;
        if (!tt_poke_copy(out, &p, 22)) return 0;
    }
    return total;
}
static GpStatus convert(GpImage *img, INT *failed, INT type, const WCHAR *desc, GpBitmap **out)
{
    GpMeta *m = meta_of(img);
    if (!m || !out || !tt_mem_writable(out, sizeof(*out)) ||
        (failed && !tt_mem_writable(failed, sizeof(*failed))) ||
        type < EmfTypeEmfOnly || type > EmfTypeEmfPlusDual) return InvalidParameter;
    if (m->hdr.Type == MetafileTypeEmfPlusOnly || m->hdr.Type == MetafileTypeEmfPlusDual) return InvalidParameter;
    const Gdi &gd = gdi();
    if (!m->emf) {
        if (!m->recording) return InvalidParameter;
        /* Win11: converting an open/recording EmfOnly metafile succeeds and yields a valid EMF+ metafile */
        HDC ref = gd.CreateCompatibleDC(nullptr);
        if (!ref) return OutOfMemory;
        GpRectF fr = { (REAL)m->hdr.X, (REAL)m->hdr.Y, (REAL)std::max(m->hdr.Width, 1), (REAL)std::max(m->hdr.Height, 1) };
        GpBitmap *nb = nullptr;
        GpStatus st = record(nullptr, nullptr, ref, type, &fr, FramePixel, desc, &nb);
        gd.DeleteDC(ref);
        if (st != Ok) return st;
        gp_meta_end_recording(nb);
        if (failed && !tt_poke(failed, (INT)FALSE)) { gp_bitmap_destroy(nb); return InvalidParameter; }
        if (!tt_poke(out, nb)) { gp_bitmap_destroy(nb); return InvalidParameter; }
        return Ok;
    }
    HANDLE c = gd.CopyEnhMetaFileW(m->emf, nullptr);
    if (!c) return OutOfMemory;
    GpBitmap *nb = nullptr;
    GpStatus st = from_emf(c, &nb);
    if (st != Ok) { gd.DeleteEnhMetaFile(c); return st; }
    if (failed && !tt_poke(failed, (INT)(type != EmfTypeEmfOnly))) { gp_bitmap_destroy(nb); return InvalidParameter; }
    if (!tt_poke(out, nb)) { gp_bitmap_destroy(nb); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipConvertToEmfPlus(const GpGraphics *g, GpImage *img, INT *failed, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    return convert(img, failed, type, desc, out);
}
static WINAPI GpStatus tt_GdipConvertToEmfPlusToFile(const GpGraphics *g, GpImage *img, INT *failed, const WCHAR *file, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE) || !file || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *res = nullptr;
    GpStatus st = convert(img, failed, type, desc, &res);
    if (st != Ok) return st;
    HANDLE f = gdi().CopyEnhMetaFileW(res->meta->emf, file);
    if (!f) { gp_bitmap_destroy(res); return Win32Error; }
    gdi().DeleteEnhMetaFile(f);
    if (!tt_poke(out, res)) { gp_bitmap_destroy(res); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipConvertToEmfPlusToStream(const GpGraphics *g, GpImage *img, INT *failed, IStream_ *s, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE) || !s || !out || !tt_mem_writable(out, sizeof(*out)) || !tt_probe_com_iface(s, 14, true)) return InvalidParameter;
    *out = nullptr;
    GpBitmap *res = nullptr;
    GpStatus st = convert(img, failed, type, desc, &res);
    if (st != Ok) return st;
    UINT n = gdi().GetEnhMetaFileBits(res->meta->emf, 0, nullptr);
    HeapBytes v(n);
    size_t put = 0;
    HRESULT whr = E_FAIL;
    if (n && v.p && gdi().GetEnhMetaFileBits(res->meta->emf, n, v.p) == n) {
        tt::UnwindUndo res_undo(res, [](void *p) { if (p && !tt_unwind_ending) gp_bitmap_destroy((GpBitmap *)p); });
        tt::UnwindUndo buf_undo(v.p, [](void *p) { if (p && !tt_unwind_ending) free(p); });
        whr = tt_istream_write_exact(s, v.p, n, &put);
        buf_undo.end();
        res_undo.end();
    }
    if (whr < 0 || put != n) {
        gp_bitmap_destroy(res);
        return (!v.p && n) || whr == E_OUTOFMEMORY ? OutOfMemory : Win32Error;
    }
    if (!tt_poke(out, res)) { gp_bitmap_destroy(res); return InvalidParameter; }
    return Ok;
}

/* ================================================================== enumeration & playback */
typedef BOOL (WINAPI *EnumProc)(INT type, UINT flags, UINT size, const BYTE *data, void *user);
static WINAPI GpStatus tt_GdipPlayMetafileRecord(GpImage *img, INT type, UINT flags, UINT size, const BYTE *data)
{
    GpMeta *m = meta_of(img);
    if (!m || !__atomic_load_n(&m->enumerating, __ATOMIC_ACQUIRE) || (size && (!data || !tt_mem_readable(data, size)))) return InvalidParameter;
    if (__atomic_load_n(&m->enum_owner, __ATOMIC_ACQUIRE) != (uintptr_t)&gp::lock_tag) return ObjectBusy;
    if (type >= 0x4000) return play_emfplus_record(m, type, flags, size, data);
    if (type < 1 || type > 0x7a) return Ok;
    if (type == 1 /* EMR_HEADER */ || type == 14 /* EMR_EOF */) return Ok;
    if (size > UINT32_MAX - 11u) return InvalidParameter;
    UINT n = (8 + size + 3) & ~3u;
    size_t o = m->played_size, need = 0, total_sz = 0;
    if (!tt::checked_add(o, (size_t)n, &need) ||
        !tt::checked_add(m->play.emf_hsize, need, &total_sz) ||
        !tt::checked_add(total_sz, (size_t)20u, &total_sz) ||
        total_sz > UINT32_MAX || m->played_n > UINT32_MAX - 2u)
        return OutOfMemory;
    if (need > m->played_cap) {
        size_t dbl = m->played_cap <= SIZE_MAX / 2 ? m->played_cap * 2 : need;
        size_t cap = std::max(need, dbl);
        if (!tt::can_alloc_hw(cap)) cap = need;
        if (!tt::can_alloc_hw(cap)) return OutOfMemory;
        BYTE *p = (BYTE *)realloc(m->played, cap);
        if (!p && cap > need) p = (BYTE *)realloc(m->played, cap = need);
        if (!p) return OutOfMemory;
        m->played = p; m->played_cap = cap;
    }
    if (size && !tt_probe_peek_copy(&m->played[o + 8], data, size)) return InvalidParameter;
    tt_wr32_le(&m->played[o], (DWORD)type);
    tt_wr32_le(&m->played[o + 4], n);
    memset(&m->played[o + 8 + size], 0, n - 8 - size);
    m->played_size = o + n;
    m->played_n++;
    return Ok;
}
static void unwind_enumerate(void *p)
{
    auto *b = (GpBitmap *)p;
    if (!b || !b->meta) return;
    GpMeta *m = b->meta;
    BYTE *bits = const_cast<BYTE *>(m->play.emf_bits);
    end_play_ctx(m);
    __atomic_store_n(&m->enum_owner, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&m->enumerating, false, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&b->busy, 1, __ATOMIC_ACQ_REL);
    tt_heap_free(bits);
}
[[gnu::noinline]] static WINAPI GpStatus enumerate(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, const GpRectF *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    tt_undo_left();
    static tt::FiberVal<int> play_depth;
    GpMeta *m = meta_of(img);
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE) || !dst || count != 3 || !src) return InvalidParameter;
    if (!tt_mem_readable(dst, 3 * sizeof(*dst)) || !tt_mem_readable(src, sizeof(*src))) return InvalidParameter;
    if (!m || !m->emf) return InvalidParameter;
    if (__atomic_load_n(&m->enumerating, __ATOMIC_ACQUIRE)) return ObjectBusy;
    if (!cb || !tt_code_callable((const void *)cb)) return InvalidParameter;
    if (play_depth.get() >= 16) return GenericError;
    GpPointF ldst[3] = { dst[0], dst[1], dst[2] };
    GpRectF lsrc = *src;
    int saved_depth = 0;
    tt::UnwindUndo enum_undo(nullptr, unwind_enumerate);
    tt::UnwindUndo depth_undo(
        [&] { return (void *)(uintptr_t)(saved_depth = play_depth.get()); },
        [](void *p) { play_depth.set((int)(uintptr_t)p); });
    GP_LOCK(g);
    struct DepthGuard {
        int saved; tt::UnwindUndo &u;
        DepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { play_depth.set(s + 1); }
        ~DepthGuard() { u.back(); play_depth.set(saved); }
    } dg(saved_depth, depth_undo);
    const Gdi &gd = gdi();
    UINT n = gd.GetEnhMetaFileBits(m->emf, 0, nullptr);
    if (n < 88) return GenericError;
    BYTE *bits = (BYTE *)tt_heap_alloc(n, false);
    if (!bits) return OutOfMemory;
    if (gd.GetEnhMetaFileBits(m->emf, n, bits) != n) { tt_heap_free(bits); return GenericError; }
    DWORD hsize = tt_rd32_le(&bits[4]);
    if (hsize < 88 || hsize > n) { tt_heap_free(bits); return GenericError; }
    bool is_ep = (m->hdr.Type == MetafileTypeEmfPlusOnly || m->hdr.Type == MetafileTypeEmfPlusDual);
    bool gdi_active = !is_ep;
    bool expected = false;
    if (!__atomic_compare_exchange_n(&m->enumerating, &expected, true, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        tt_heap_free(bits);
        return ObjectBusy;
    }
    __atomic_store_n(&m->enum_owner, (uintptr_t)&gp::lock_tag, __ATOMIC_RELEASE);
    m->played_size = 0; m->played_n = 0;
    begin_play_ctx(m, g, ldst, lsrc, unit, ia, bits, hsize);
    __atomic_add_fetch(&((GpBitmap *)img)->busy, 1, __ATOMIC_ACQ_REL);
    enum_undo.held(img);
    bool cont = true;
    for (size_t o = 0; cont && o <= n && n - o >= 8;) {
        DWORD rt = tt_rd32_le(&bits[o]), rs = tt_rd32_le(&bits[o + 4]);
        if (rs < 8 || rs > n - o) break;
        if (rt == 70 /* EMR_GDICOMMENT */ && rs >= 16) {
            DWORD cb_sz = tt_rd32_le(&bits[o + 8]);
            if (cb_sz >= 4 && cb_sz <= rs - 12 && !memcmp(&bits[o + 12], "EMF+", 4)) {
                size_t eo = 4;
                while (cont && eo <= cb_sz && cb_sz - eo >= 12) {
                    WORD et = tt_rd16_le(&bits[o + 12 + eo]);
                    WORD ef = tt_rd16_le(&bits[o + 12 + eo + 2]);
                    DWORD es = tt_rd32_le(&bits[o + 12 + eo + 4]);
                    DWORD ed = tt_rd32_le(&bits[o + 12 + eo + 8]);
                    if (es < 12 || es > cb_sz - eo || ed > es - 12) break;
                    gdi_active = (et == EmfPlusGetDC);
                    { tt::CallOut app; cont = cb((INT)et, ef, ed, ed ? &bits[o + 12 + eo + 12] : nullptr, user) != FALSE; }
                    eo += es;
                }
                o += rs;
                continue;
            }
        }
        if (rt == 1 || rt == 14 || gdi_active) {
            tt::CallOut app;
            cont = cb((INT)rt, 0, rs - 8, rs > 8 ? &bits[o + 8] : nullptr, user) != FALSE;
        }
        o += rs;
        if (rt == 14) break;
    }
    GpStatus st = flush_played_gdi(m);
    enum_undo.end();
    end_play_ctx(m);
    __atomic_store_n(&m->enum_owner, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&m->enumerating, false, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&((GpBitmap *)img)->busy, 1, __ATOMIC_ACQ_REL);
    tt_heap_free(bits);
    return st;
}

/* direct vector draw of an EMF+ metafile onto destination GpGraphics */
static BOOL WINAPI draw_all_cb(INT type, UINT flags, UINT size, const BYTE *data, void *user)
{
    tt_GdipPlayMetafileRecord((GpImage *)user, type, flags, size, data);
    return TRUE;
}
namespace gp {
bool meta_draw_emfplus(GpGraphics *g, GpBitmap *img, const GpPointF *world_pts, REAL sx, REAL sy, REAL sw, REAL sh, const GpImageAttributes *ia, GpStatus *out_st)
{
    GpMeta *m = img ? img->meta : nullptr;
    if (!m || !m->emf || (m->hdr.Type != MetafileTypeEmfPlusOnly && m->hdr.Type != MetafileTypeEmfPlusDual)) return false;
    GpRectF sr = { sx, sy, sw, sh };
    *out_st = enumerate(g, img, world_pts, 3, &sr, UnitPixel, draw_all_cb, img, ia);
    return true;
}
}

namespace {
GpRectF whole(GpImage *img)
{
    GpMeta *m = meta_of(img);
    GpBitmap *b = (GpBitmap *)img;
    return m ? GpRectF{ (REAL)m->hdr.X, (REAL)m->hdr.Y, (REAL)b->w, (REAL)b->h } : GpRectF{};
}
void at_point(GpGraphics *g, GpImage *img, GpPointF p, GpPointF out[3])
{
    GpBitmap *b = (GpBitmap *)img;
    REAL w = b->w, h = b->h;
    if (g && b->dpix > 0 && b->dpiy > 0) {
        REAL ux = unit_px(g->st.page_unit == UnitDisplay ? UnitPixel : g->st.page_unit, g->dpix) * g->st.page_scale;
        REAL uy = unit_px(g->st.page_unit == UnitDisplay ? UnitPixel : g->st.page_unit, g->dpiy) * g->st.page_scale;
        w = b->w * g->dpix / b->dpix / (ux > 0 ? ux : 1); h = b->h * g->dpiy / b->dpiy / (uy > 0 ? uy : 1);
    }
    out[0] = p; out[1] = GpPointF{ p.X + w, p.Y }; out[2] = GpPointF{ p.X, p.Y + h };
}
void rect_pts(const GpRectF &r, GpPointF out[3]) { out[0] = GpPointF{ r.X, r.Y }; out[1] = GpPointF{ r.X + r.Width, r.Y }; out[2] = GpPointF{ r.X, r.Y + r.Height }; }
GpPointF pf(const GpPoint &p) { return GpPointF{ (REAL)p.X, (REAL)p.Y }; }
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestPoints(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, const GpRectF *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    return enumerate(g, img, dst, count, src, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileSrcRectDestPointsI(GpGraphics *g, GpImage *img, const GpPoint *dst, INT count, const GpRect *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || count != 3 || !src) return InvalidParameter;
    GpPointF p[3] = { pf(dst[0]), pf(dst[1]), pf(dst[2]) };
    GpRectF s = rectf(src);
    return enumerate(g, img, p, 3, &s, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileSrcRectDestRect(GpGraphics *g, GpImage *img, const GpRectF *dst, const GpRectF *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF p[3]; rect_pts(*dst, p);
    return enumerate(g, img, p, 3, src, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileSrcRectDestRectI(GpGraphics *g, GpImage *img, const GpRect *dst, const GpRect *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpRectF d = rectf(dst), s = rectf(src);
    GpPointF p[3]; rect_pts(d, p);
    return enumerate(g, img, p, 3, &s, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileSrcRectDestPoint(GpGraphics *g, GpImage *img, const GpPointF *dst, const GpRectF *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpRectF d{ dst->X, dst->Y, src->Width, src->Height };
    GpPointF p[3]; rect_pts(d, p);
    return enumerate(g, img, p, 3, src, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileSrcRectDestPointI(GpGraphics *g, GpImage *img, const GpPoint *dst, const GpRect *src, INT unit, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpPointF d = pf(*dst);
    GpRectF s = rectf(src);
    return tt_GdipEnumerateMetafileSrcRectDestPoint(g, img, &d, &s, unit, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestPoints(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    GpRectF s = whole(img);
    return enumerate(g, img, dst, count, &s, UnitPixel, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestPointsI(GpGraphics *g, GpImage *img, const GpPoint *dst, INT count, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || count != 3) return InvalidParameter;
    GpPointF p[3] = { pf(dst[0]), pf(dst[1]), pf(dst[2]) };
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestRect(GpGraphics *g, GpImage *img, const GpRectF *dst, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF p[3]; rect_pts(*dst, p);
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestRectI(GpGraphics *g, GpImage *img, const GpRect *dst, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst) return InvalidParameter;
    GpRectF d = rectf(dst);
    return tt_GdipEnumerateMetafileDestRect(g, img, &d, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestPoint(GpGraphics *g, GpImage *img, const GpPointF *dst, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst || !img) return InvalidParameter;
    GpPointF p[3]; at_point(g, img, *dst, p);
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI __attribute__((no_stack_protector)) GpStatus tt_GdipEnumerateMetafileDestPointI(GpGraphics *g, GpImage *img, const GpPoint *dst, EnumProc cb, void *user, const GpImageAttributes *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF d = pf(*dst);
    return tt_GdipEnumerateMetafileDestPoint(g, img, &d, cb, user, ia);
}
static WINAPI GpStatus tt_GdipPlayTSClientRecord(GpGraphics *, WORD, WORD, UINT, const BYTE *) { return NotImplemented; }

TT_EXPORTS("gdiplus", gdiplus_metafile,
    TT_X(GdipCreateMetafileFromEmf), TT_X(GdipCreateMetafileFromWmf), TT_X(GdipCreateMetafileFromWmfFile), TT_X(GdipCreateMetafileFromFile),
    TT_X(GdipCreateMetafileFromStream), TT_X(GdipRecordMetafile), TT_X(GdipRecordMetafileI), TT_X(GdipRecordMetafileFileName),
    TT_X(GdipRecordMetafileFileNameI), TT_X(GdipRecordMetafileStream), TT_X(GdipRecordMetafileStreamI),
    TT_X(GdipSetMetafileDownLevelRasterizationLimit), TT_X(GdipGetMetafileDownLevelRasterizationLimit),
    TT_X(GdipGetMetafileHeaderFromMetafile), TT_X(GdipGetMetafileHeaderFromEmf), TT_X(GdipGetMetafileHeaderFromWmf),
    TT_X(GdipGetMetafileHeaderFromFile), TT_X(GdipGetMetafileHeaderFromStream), TT_X(GdipGetHemfFromMetafile), TT_X(GdipEmfToWmfBits),
    TT_X(GdipConvertToEmfPlus), TT_X(GdipConvertToEmfPlusToFile), TT_X(GdipConvertToEmfPlusToStream), TT_X(GdipPlayMetafileRecord),
    TT_X(GdipEnumerateMetafileSrcRectDestPoints), TT_X(GdipEnumerateMetafileSrcRectDestPointsI), TT_X(GdipEnumerateMetafileSrcRectDestRect),
    TT_X(GdipEnumerateMetafileSrcRectDestRectI), TT_X(GdipEnumerateMetafileSrcRectDestPoint), TT_X(GdipEnumerateMetafileSrcRectDestPointI),
    TT_X(GdipEnumerateMetafileDestPoints), TT_X(GdipEnumerateMetafileDestPointsI), TT_X(GdipEnumerateMetafileDestRect),
    TT_X(GdipEnumerateMetafileDestRectI), TT_X(GdipEnumerateMetafileDestPoint), TT_X(GdipEnumerateMetafileDestPointI),
    TT_X(GdipPlayTSClientRecord))
