/*
 * GDI+ metafiles on Titania's GDI EMF support (src/metafile.cpp).
 *
 * A metafile is a GpBitmap (ImageTypeMetafile) with the EMF in GpMeta: its pixels are the EMF played at the frame's
 * pixel size, alpha from two plays (on black and on white), so every image function (size, drawing, cloning, saving)
 * works on it. A recording metafile draws into those pixels through a Graphics; when that Graphics is deleted the
 * recording ends and becomes an EMF holding the picture as a STRETCHDIBITS record. Recordings are EMF only: no EMF+
 * records (EmfTypeEmfPlusOnly/Dual record the same GDI EMF and report MetafileTypeEmf).
 *
 * Enumeration hands every EMF record to the callback; GdipPlayMetafileRecord collects the played records into an EMF
 * that is drawn at the destination once the enumeration is over. WMF metafiles are converted to EMF
 * (SetWinMetaFileBits), so they enumerate EMF records.
 */
#include "gdiplus_draw.h"
#include "istream.h"
#include <string>

using namespace gp;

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
/* the GDI/kernel32 entry points, resolved once (gp_api: the builtin export tables) */
Gdi load_gdi()
{
    Gdi G;
#define L(dll, n) G.n = (decltype(G.n))gp_api(dll, #n)
    L("gdi32", GetEnhMetaFileHeader); L("gdi32", GetEnhMetaFileBits); L("gdi32", SetEnhMetaFileBits); L("gdi32", DeleteEnhMetaFile);
    L("gdi32", CopyEnhMetaFileW); L("gdi32", GetEnhMetaFileW); L("gdi32", PlayEnhMetaFile); L("gdi32", GetMetaFileBitsEx);
    L("gdi32", SetWinMetaFileBits); L("gdi32", GetWinMetaFileBits); L("gdi32", DeleteMetaFile); L("gdi32", GetMetaFileW);
    L("gdi32", CreateEnhMetaFileW); L("gdi32", CloseEnhMetaFile); L("gdi32", StretchDIBits); L("gdi32", GetDeviceCaps);
    L("gdi32", CreateCompatibleDC); L("gdi32", DeleteDC); L("gdi32", CreateDIBSection); L("gdi32", SelectObject);
    L("gdi32", DeleteObject); L("kernel32", CreateFileW); L("kernel32", ReadFile); L("kernel32", WriteFile);
    L("kernel32", GetFileSizeEx); L("kernel32", CloseHandle);
#undef L
    return G;
}
const Gdi &gdi()
{
    static const Gdi G = load_gdi();   /* two racing first calls compute the same table */
    return G;
}
enum { MetafileTypeWmf = 1, MetafileTypeWmfPlaceable, MetafileTypeEmf, MetafileTypeEmfPlusOnly, MetafileTypeEmfPlusDual };
enum { EmfTypeEmfOnly = 3, EmfTypeEmfPlusOnly, EmfTypeEmfPlusDual };
enum { FramePixel = 2, FramePoint, FrameInch, FrameDocument, FrameMillimeter, FrameGdi };
}

struct GpMeta {
    HANDLE emf = nullptr;
    UINT mtype = MetafileTypeEmf;
    MetafileHeader_ hdr{};
    /* recording: EMF DC created while ref HDC is alive (caller may DeleteDC(ref) before ending recording) */
    bool recording = false;
    HDC rec_dc = nullptr;
    REAL rec_dpix = 96, rec_dpiy = 96;
    RECTL_ frame{};               /* 0.01 mm */
    IStream_ *stream = nullptr;
    UINT dl_limit = 96;
    /* enumeration: the records GdipPlayMetafileRecord played; malloc'd, a failed growth is OutOfMemory (review 261
     * R-L2: with -fno-exceptions a std::vector ends the process) */
    bool enumerating = false;
    BYTE *played = nullptr;
    size_t played_size = 0, played_cap = 0;
    UINT played_n = 0;
    GpMeta() = default;
    GpMeta(const GpMeta &) = delete;
    GpMeta &operator=(const GpMeta &) = delete;
    ~GpMeta() { free(played); }
};

namespace {
GpMeta *meta_of(GpImage *img) { return img && img->type == ImageTypeMetafile ? ((GpBitmap *)img)->meta : nullptr; }
INT round_i(double v) { return to_int(floor(v + 0.5)); }   /* out of range: INT_MIN, no UB (review 261 M4) */

/* MetafileHeader of an EMF (Windows: GenericError when it is not one) */
bool emf_header(HANDLE emf, MetafileHeader_ &h)
{
    BYTE eh[108] = {};
    if (!emf || gdi().GetEnhMetaFileHeader(emf, sizeof eh, eh) < 88) return false;
    RECTL_ fr; memcpy(&fr, eh + 24, 16);
    LONG dev[2], mm[2]; memcpy(dev, eh + 72, 8); memcpy(mm, eh + 80, 8);
    memset(&h, 0, sizeof h);
    h.Type = MetafileTypeEmf;
    memcpy(&h.Size, eh + 48, 4);
    memcpy(&h.Version, eh + 44, 4);
    h.DpiX = mm[0] > 0 && dev[0] > 0 ? (REAL)(dev[0] * 25.4 / mm[0]) : 96;
    h.DpiY = mm[1] > 0 && dev[1] > 0 ? (REAL)(dev[1] * 25.4 / mm[1]) : 96;
    h.X = round_i(fr.left / 2540.0 * h.DpiX); h.Y = round_i(fr.top / 2540.0 * h.DpiY);
    h.Width = round_i(((double)fr.right - fr.left) / 2540.0 * h.DpiX); h.Height = round_i(((double)fr.bottom - fr.top) / 2540.0 * h.DpiY);
    memcpy(h.u.Emf, eh, 88);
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

/* a metafile image of emf (owned on success) with hdr */
GpStatus new_metafile(HANDLE emf, const MetafileHeader_ &hdr, UINT mtype, GpBitmap **out)
{
    /* the header's pixels come from the (untrusted) file: the raster is capped at 64 Mpx (with the bitmap and the two
     * DIBs of render about 768 MiB), a larger EMF is rasterised smaller at a DPI scaled alike, so its physical size
     * and its header stay. shortcut: drawn larger than the cap it is blurry; upgrade by playing the EMF at draw time.
     * A recording that large has no smaller raster to draw into: OutOfMemory (review 261 M4). The image reports the
     * raster's size and DPI, not the header's (review 261 R-L1, accepted) */
    const double cap = 64.0 * 1024 * 1024;
    double fw = std::max(hdr.Width, 1), fh = std::max(hdr.Height, 1), k = fw * fh > cap ? sqrt(cap / (fw * fh)) : 1;
    if (k < 1 && !emf) return OutOfMemory;
    UINT w = (UINT)std::max(fw * k, 1.0), h = (UINT)std::max(fh * k, 1.0);
    /* a side clamped up to 1 must not let the other keep its size: 2^31 x 1 and 1 x 2^31 (review 261 R-M1);
     * w <= cap keeps cap / w >= 1 */
    w = (UINT)std::min<double>(w, cap); h = (UINT)std::min<double>(h, std::floor(cap / w));
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new(w, h, PF_32bppPARGB, &b);
    if (st != Ok) return st;
    if (emf && !render(emf, w, h, b->bits, b->stride)) { delete b; return OutOfMemory; }
    b->type = ImageTypeMetafile;
    b->raw = mtype <= MetafileTypeWmfPlaceable ? ImageFormatWMF : ImageFormatEMF;
    b->dpix = (REAL)(hdr.DpiX * (w / fw)); b->dpiy = (REAL)(hdr.DpiY * (h / fh));
    b->flags = 0x2 /* HasAlpha */ | 0x40000 /* ReadOnly */;
    b->meta = new GpMeta();
    b->meta->emf = emf; b->meta->hdr = hdr; b->meta->mtype = mtype;
    b->meta->hdr.Type = mtype;
    *out = b;
    return Ok;
}
GpStatus from_emf(HANDLE emf, GpBitmap **out)
{
    MetafileHeader_ h;
    if (!emf_header(emf, h)) return GenericError;
    return new_metafile(emf, h, MetafileTypeEmf, out);
}
/* a WMF (the bits of an HMETAFILE or a file without its placeable header) as a metafile */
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
    if (pl && pl->Inch > 0) {
        h.DpiX = h.DpiY = pl->Inch;
        h.X = pl->Left; h.Y = pl->Top; h.Width = pl->Right - pl->Left; h.Height = pl->Bottom - pl->Top;
        /* the pixels at 96 dpi */
        MetafileHeader_ px = h;
        px.Width = round_i(h.Width * 96.0 / pl->Inch); px.Height = round_i(h.Height * 96.0 / pl->Inch);
        GpStatus st = new_metafile(emf, px, MetafileTypeWmfPlaceable, out);
        if (st != Ok) { gdi().DeleteEnhMetaFile(emf); return st; }
        (*out)->meta->hdr = h; (*out)->meta->hdr.Type = MetafileTypeWmfPlaceable;
        return Ok;
    }
    GpStatus st = new_metafile(emf, h, MetafileTypeWmf, out);
    if (st != Ok) gdi().DeleteEnhMetaFile(emf);
    else (*out)->raw = ImageFormatEMF;   /* Win11: non-placeable WMF reports ImageFormatEMF */
    return st;
}
/* EMF, placeable WMF or WMF bytes */
GpStatus from_bytes(const BYTE *p, size_t n, GpBitmap **out)
{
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
/* the buffers of read_file/read_stream (up to 1 GiB) come from malloc: a failure is OutOfMemory (review 261 M3) */
GpStatus read_file(const WCHAR *name, wic_buf &v)
{
    const Gdi &g = gdi();
    HANDLE h = g.CreateFileW(name, 0x80000000, 1, nullptr, 3, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return GenericError;
    int64_t size = 0;
    DWORD got = 0;
    GpStatus st = g.GetFileSizeEx(h, &size) && size > 0 && size < 0x40000000 ? Ok : GenericError;
    if (st == Ok && !v.alloc((size_t)size)) st = OutOfMemory;
    if (st == Ok && !(g.ReadFile(h, v.p, (DWORD)size, &got, nullptr) && got == (DWORD)size)) st = GenericError;
    g.CloseHandle(h);
    return st;
}
/* exactly the stream's bytes (its Stat size): nothing is read at or past the end, and nothing past the first bytes
 * unless they start a metafile (topic 215: strict streams) */
GpStatus read_stream(IStream_ *s, wic_buf &v)
{
    STATSTG_ st{};
    if (s->Stat(&st, 1 /* STATFLAG_NONAME */) < 0 || st.cbSize < 18 || st.cbSize > 0x40000000) return GenericError;
    if (s->Seek(0, 0, nullptr) < 0) return GenericError;
    size_t n = (size_t)st.cbSize, head = std::min<size_t>(n, 44);
    if (!v.alloc(n)) return OutOfMemory;
    ULONG got = 0;
    if (s->Read(v.p, (ULONG)head, &got) < 0 || got != head) return GenericError;
    const BYTE *p = v.p;
    bool emf = n >= 88 && p[0] == 1 && !p[1] && !p[2] && !p[3] && !memcmp(p + 40, " EMF", 4);
    bool apm = p[0] == 0xd7 && p[1] == 0xcd && p[2] == 0xc6 && p[3] == 0x9a;
    bool wmf = (p[0] == 1 || p[0] == 2) && !p[1] && p[2] == 9 && !p[3];
    if (!emf && !apm && !wmf) return GenericError;
    for (size_t o = head; o < n;) {
        ULONG want = (ULONG)std::min<size_t>(n - o, 1u << 20);
        got = 0;
        if (s->Read(v.p + o, want, &got) < 0 || !got || got > want) return GenericError;
        o += got;
    }
    return Ok;
}
}

/* loading through GdipLoadImageFromFile/Stream when no bitmap codec takes the data */
GpStatus gp_metafile_from_bytes(const BYTE *p, size_t n, GpBitmap **out) { return from_bytes(p, n, out); }
GpMeta *gp_meta_clone(const GpMeta *m)
{
    GpMeta *c = new GpMeta();
    c->mtype = m->mtype; c->hdr = m->hdr; c->dl_limit = m->dl_limit;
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
    if (m->stream) m->stream->Release();
    delete m;
}
/* the recording Graphics of b goes: the picture becomes the EMF */
void gp_meta_end_recording(GpBitmap *b)
{
    GpMeta *m = b->meta;
    if (!m || !m->recording) return;
    m->recording = false;
    HDC dc = m->rec_dc;
    m->rec_dc = nullptr;
    if (!dc) return;
    const Gdi &g = gdi();
    /* malloc: without memory the metafile stays empty (no EMF), not std::terminate (review 261 M3) */
    size_t pn;
    wic_buf px, mask;
    if (!wic_alloc_size(b->w, b->h, 4, &pn) || !px.alloc(pn) || !mask.alloc(pn)) {
        HANDLE h = g.CloseEnhMetaFile(dc);
        if (h) g.DeleteEnhMetaFile(h);
        return;
    }
    /* the pixels as a DIB over the frame in the reference device's pixels */
    INT stride = b->stride;
    for (UINT y = 0; y < b->h; y++) memcpy(px.p + (size_t)y * b->w * 4, b->bits + (intptr_t)y * stride, (size_t)b->w * 4);
    /* transparent pixels leave the target alone: a mask (white where transparent) ANDed in, then the premultiplied
     * colours ORed over it */
    bool any_clear = false;
    for (size_t i = 0; i < pn; i += 4) {
        BYTE v = px.p[i + 3] ? 0 : 0xff;
        any_clear |= v != 0;
        mask.p[i] = mask.p[i + 1] = mask.p[i + 2] = v; mask.p[i + 3] = 0;
    }
    BIH_ bi = { sizeof bi, (LONG)b->w, -(LONG)b->h, 1, 32, 0, 0, 0, 0, 0, 0 };
    if (any_clear) {
        g.StretchDIBits(dc, m->hdr.X, m->hdr.Y, (int)b->w, (int)b->h, 0, 0, (int)b->w, (int)b->h, mask.p, &bi, 0, 0x008800C6 /* SRCAND */);
        g.StretchDIBits(dc, m->hdr.X, m->hdr.Y, (int)b->w, (int)b->h, 0, 0, (int)b->w, (int)b->h, px.p, &bi, 0, 0x00EE0086 /* SRCPAINT */);
    } else g.StretchDIBits(dc, m->hdr.X, m->hdr.Y, (int)b->w, (int)b->h, 0, 0, (int)b->w, (int)b->h, px.p, &bi, 0, 0x00CC0020 /* SRCCOPY */);
    m->emf = g.CloseEnhMetaFile(dc);
    MetafileHeader_ h;
    if (m->emf && emf_header(m->emf, h)) { h.Type = MetafileTypeEmf; m->hdr = h; }
    if (m->stream && m->emf) {
        UINT n = g.GetEnhMetaFileBits(m->emf, 0, nullptr);
        std::vector<BYTE> v(n);
        if (n && g.GetEnhMetaFileBits(m->emf, n, v.data()) == n) { ULONG put = 0; m->stream->Write(v.data(), n, &put); }
    }
    b->flags |= 0x40000;
    b->dirty();
}
bool gp_meta_recording(const GpBitmap *b) { return b->meta && b->meta->recording; }
REAL gp_meta_rec_dpix(const GpBitmap *b) { return b->meta ? b->meta->rec_dpix : b->dpix; }
REAL gp_meta_rec_dpiy(const GpBitmap *b) { return b->meta ? b->meta->rec_dpiy : b->dpiy; }
bool gp_meta_bounds(const GpImage *img, GpRectF *r)
{
    if (!img || img->type != ImageTypeMetafile || !((const GpBitmap *)img)->meta) return false;
    const MetafileHeader_ &h = ((const GpBitmap *)img)->meta->hdr;
    *r = GpRectF{ (REAL)h.X, (REAL)h.Y, (REAL)h.Width, (REAL)h.Height };
    return true;
}

/* ================================================================== creation */
static WINAPI GpStatus tt_GdipCreateMetafileFromEmf(HANDLE emf, BOOL del, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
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
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!wmf) return InvalidParameter;
    UINT n = gdi().GetMetaFileBitsEx(wmf, 0, nullptr);
    if (!n) return GenericError;
    std::vector<BYTE> v(n);
    gdi().GetMetaFileBitsEx(wmf, n, v.data());
    GpStatus st = from_wmf_bits(v.data(), n, pl, out);
    if (st == Ok && del) gdi().DeleteMetaFile(wmf);
    return st;
}
static WINAPI GpStatus tt_GdipCreateMetafileFromWmfFile(const WCHAR *file, const WmfPlaceable_ *pl, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!file) return InvalidParameter;
    wic_buf v;
    if (GpStatus st = read_file(file, v)) return st;
    if (v.n >= 88 && v.p[0] == 1 && !v.p[1] && !v.p[2] && !v.p[3] && !memcmp(v.p + 40, " EMF", 4))
        return from_bytes(v.p, v.n, out);
    if (v.n >= 22 && v.p[0] == 0xd7 && v.p[1] == 0xcd && v.p[2] == 0xc6 && v.p[3] == 0x9a) {
        WmfPlaceable_ fpl; memcpy(&fpl, v.p, sizeof fpl);
        return from_wmf_bits(v.p + 22, (UINT)(v.n - 22), pl ? pl : &fpl, out);
    }
    return from_wmf_bits(v.p, (UINT)v.n, pl, out);
}
static WINAPI GpStatus tt_GdipCreateMetafileFromFile(const WCHAR *file, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!file) return InvalidParameter;
    wic_buf v;
    if (GpStatus st = read_file(file, v)) return st;
    return from_bytes(v.p, v.n, out);
}
static WINAPI GpStatus tt_GdipCreateMetafileFromStream(IStream_ *s, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!s) return InvalidParameter;
    wic_buf v;
    if (GpStatus st = read_stream(s, v)) return st;
    return from_bytes(v.p, v.n, out);
}

/* ================================================================== recording */
static GpStatus record(const WCHAR *file, IStream_ *stream, HDC ref, INT type, const GpRectF *fr, INT unit, const WCHAR *desc, GpBitmap **out)
{
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!ref || type < EmfTypeEmfOnly || type > EmfTypeEmfPlusDual) return InvalidParameter;
    const Gdi &g = gdi();
    INT hres = g.GetDeviceCaps(ref, 8), vres = g.GetDeviceCaps(ref, 10), hmm = g.GetDeviceCaps(ref, 4), vmm = g.GetDeviceCaps(ref, 6);
    REAL dpix = hmm > 0 ? hres * 25.4f / hmm : 96, dpiy = vmm > 0 ? vres * 25.4f / vmm : 96;
    RECTL_ frame;   /* 0.01 mm */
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
        frame = RECTL_{ (LONG)lrintf(fr->X * fx), (LONG)lrintf(fr->Y * fy), (LONG)lrintf((fr->X + fr->Width) * fx), (LONG)lrintf((fr->Y + fr->Height) * fy) };
    } else frame = RECTL_{ 0, 0, (LONG)(hmm * 100), (LONG)(vmm * 100) };   /* the whole reference device */
    MetafileHeader_ h{};
    h.Type = MetafileTypeEmf; h.Version = 0x10000; h.DpiX = dpix; h.DpiY = dpiy;
    h.X = round_i(frame.left / 2540.0 * dpix); h.Y = round_i(frame.top / 2540.0 * dpiy);
    h.Width = round_i(((double)frame.right - frame.left) / 2540.0 * dpix); h.Height = round_i(((double)frame.bottom - frame.top) / 2540.0 * dpiy);
    if (h.Width <= 0 || h.Height <= 0) return GenericError;
    /* Populate initial EMF header device metrics (non-zero szlMillimeters prevents 0/0 FP faults before close). */
    {
        UINT32 iType = 1, nSize = 88, dSig = 0x464D4520, nVer = 0x10000;
        LONG dev[2] = { hres > 0 ? hres : 96, vres > 0 ? vres : 96 };
        LONG mm[2] = { hmm > 0 ? hmm : 25, vmm > 0 ? vmm : 25 };
        memcpy(h.u.Emf + 0, &iType, 4);
        memcpy(h.u.Emf + 4, &nSize, 4);
        memcpy(h.u.Emf + 24, &frame, 16);
        memcpy(h.u.Emf + 40, &dSig, 4);
        memcpy(h.u.Emf + 44, &nVer, 4);
        memcpy(h.u.Emf + 72, dev, 8);
        memcpy(h.u.Emf + 80, mm, 8);
    }
    /* Allocate metafile before CreateEnhMetaFileW so OOM never leaves a 0-record EMF file on disk. */
    GpBitmap *b = nullptr;
    GpStatus st = new_metafile(nullptr, h, MetafileTypeEmf, &b);
    if (st != Ok) return st;
    /* Create the EMF recording DC now while ref is guaranteed alive (Windows allows DeleteDC(ref) immediately after). */
    HDC rec_dc = g.CreateEnhMetaFileW(ref, file, &frame, desc);
    if (!rec_dc) { delete b; return InvalidParameter; }
    GpMeta *m = b->meta;
    m->recording = true; m->rec_dc = rec_dc; m->frame = frame;
    INT lpx = g.GetDeviceCaps(ref, 88 /* LOGPIXELSX */), lpy = g.GetDeviceCaps(ref, 90 /* LOGPIXELSY */);
    m->rec_dpix = lpx > 0 ? (REAL)lpx : dpix; m->rec_dpiy = lpy > 0 ? (REAL)lpy : dpiy;
    if (stream) { stream->AddRef(); m->stream = stream; }
    b->flags &= ~0x40000u;
    *out = b;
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
    if (!out) return InvalidParameter;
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
    if (!out) return InvalidParameter;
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
    *dpi = m->dl_limit;
    return Ok;
}

/* ================================================================== headers and handles */
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromMetafile(GpImage *img, MetafileHeader_ *h)
{
    GpMeta *m = meta_of(img);
    if (!m || !h) return InvalidParameter;
    *h = m->hdr;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromEmf(HANDLE emf, MetafileHeader_ *h)
{
    if (!emf || !h) return InvalidParameter;
    return emf_header(emf, *h) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromWmf(HANDLE wmf, const WmfPlaceable_ *pl, MetafileHeader_ *h)
{
    if (!wmf || !pl || !h) return InvalidParameter;
    if (!gp_initialized()) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromWmf(wmf, FALSE, pl, &b);
    if (st != Ok) return st;
    *h = b->meta->hdr;
    delete b;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromFile(const WCHAR *file, MetafileHeader_ *h)
{
    if (!file || !h) return InvalidParameter;
    if (!gp_initialized()) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return InvalidParameter; }
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromFile(file, &b);
    if (st != Ok) return st;
    *h = b->meta->hdr;
    delete b;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetMetafileHeaderFromStream(IStream_ *s, MetafileHeader_ *h)
{
    if (!s || !h) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = tt_GdipCreateMetafileFromStream(s, &b);
    if (st != Ok) return st;
    *h = b->meta->hdr;
    delete b;
    return Ok;
}
/* the EMF passes to the caller, who deletes it (the metafile keeps its picture) */
static WINAPI GpStatus tt_GdipGetHemfFromMetafile(GpImage *img, HANDLE *out)
{
    GpMeta *m = meta_of(img);
    if (!m || !out || !m->emf) return InvalidParameter;
    *out = m->emf;
    m->emf = nullptr;
    return Ok;
}
/* EMF -> WMF bits (GetWinMetaFileBits), with a placeable header when asked (EmfToWmfBitsFlagsIncludePlaceable) */
static WINAPI UINT tt_GdipEmfToWmfBits(HANDLE emf, UINT size, BYTE *out, INT mapmode, INT flags)
{
    if (!emf) return 0;
    DWORD prev = tt_get_last_error();
    const Gdi &g = gdi();
    UINT n = g.GetWinMetaFileBits(emf, 0, nullptr, mapmode, nullptr);
    if (!n) { tt_set_last_error(prev); return 0; }
    bool pl = flags & 2;
    UINT total = n + (pl ? 22 : 0);
    if (!out) return total;
    if (size < total) return 0;
    if (pl) {
        BYTE eh[88];
        g.GetEnhMetaFileHeader(emf, sizeof eh, eh);
        RECTL_ fr; memcpy(&fr, eh + 24, 16);
        WmfPlaceable_ p{};
        p.Key = 0x9ac6cdd7; p.Inch = 1440;
        p.Left = (short)(fr.left * 1440 / 2540); p.Top = (short)(fr.top * 1440 / 2540);
        p.Right = (short)(fr.right * 1440 / 2540); p.Bottom = (short)(fr.bottom * 1440 / 2540);
        const WORD *w = (const WORD *)&p;
        WORD sum = 0;
        for (int i = 0; i < 10; i++) sum ^= w[i];
        p.Checksum = (short)sum;
        memcpy(out, &p, 22);
    }
    if (g.GetWinMetaFileBits(emf, n, out + (pl ? 22 : 0), mapmode, nullptr) != n) return 0;
    if (flags & 1 /* NoXORClip: nothing to strip */) {}
    return total;
}
/* no EMF+ records: the copy keeps the GDI records and conversionFailureFlag says so */
static GpStatus convert(GpImage *img, INT *failed, INT type, GpBitmap **out)
{
    GpMeta *m = meta_of(img);
    if (!m || !out || type < EmfTypeEmfOnly || type > EmfTypeEmfPlusDual) return InvalidParameter;
    if (!m->emf) return InvalidParameter;
    HANDLE c = gdi().CopyEnhMetaFileW(m->emf, nullptr);
    if (!c) return OutOfMemory;
    GpStatus st = from_emf(c, out);
    if (st != Ok) { gdi().DeleteEnhMetaFile(c); return st; }
    if (failed) *failed = type != EmfTypeEmfOnly;
    return Ok;
}
static WINAPI GpStatus tt_GdipConvertToEmfPlus(const GpGraphics *g, GpImage *img, INT *failed, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    return convert(img, failed, type, out);
}
static WINAPI GpStatus tt_GdipConvertToEmfPlusToFile(const GpGraphics *g, GpImage *img, INT *failed, const WCHAR *file, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE) || !file || !out) return InvalidParameter;
    GpStatus st = convert(img, failed, type, out);
    if (st != Ok) return st;
    HANDLE f = gdi().CopyEnhMetaFileW((*out)->meta->emf, file);
    if (!f) { delete *out; *out = nullptr; return Win32Error; }
    gdi().DeleteEnhMetaFile(f);
    return Ok;
}
static WINAPI GpStatus tt_GdipConvertToEmfPlusToStream(const GpGraphics *g, GpImage *img, INT *failed, IStream_ *s, INT type, const WCHAR *desc, GpBitmap **out)
{
    if (!g || !s || !out) return InvalidParameter;
    GpStatus st = convert(img, failed, type, out);
    if (st != Ok) return st;
    UINT n = gdi().GetEnhMetaFileBits((*out)->meta->emf, 0, nullptr);
    std::vector<BYTE> v(n);
    ULONG put = 0;
    if (!n || gdi().GetEnhMetaFileBits((*out)->meta->emf, n, v.data()) != n || s->Write(v.data(), n, &put) < 0 || put != n) {
        delete *out; *out = nullptr;
        return Win32Error;
    }
    return Ok;
}

/* ================================================================== enumeration */
typedef BOOL (WINAPI *EnumProc)(INT type, UINT flags, UINT size, const BYTE *data, void *user);
static WINAPI GpStatus tt_GdipPlayMetafileRecord(GpImage *img, INT type, UINT flags, UINT size, const BYTE *data)
{
    GpMeta *m = meta_of(img);
    if (!m || (size && !data) || !m->enumerating) return InvalidParameter;
    if (type < 1 || type > 0x7a) return Ok;   /* EMF+ and WMF record types: nothing to play into an EMF */
    if (type == 1 /* EMR_HEADER */ || type == 14 /* EMR_EOF */) return Ok;
    /* the played EMF stays within 1 GiB: bug, a size above 0xFFFFFFF4 wrapped n and the copy overran the heap (review
     * 261 L1) */
    if (size > 0x40000000u - 8 || m->played_size + 8 + size > 0x40000000u) return InvalidParameter;
    UINT n = (8 + size + 3) & ~3u;
    size_t o = m->played_size;
    if (o + n > m->played_cap) {
        size_t cap = std::max(o + n, m->played_cap * 2);
        BYTE *p = (BYTE *)realloc(m->played, cap);
        if (!p) return OutOfMemory;
        m->played = p; m->played_cap = cap;
    }
    DWORD hd[2] = { (DWORD)type, n };
    memcpy(&m->played[o], hd, 8);
    if (size) memcpy(&m->played[o + 8], data, size);
    memset(&m->played[o + 8 + size], 0, n - 8 - size);
    m->played_size = o + n;
    m->played_n++;
    return Ok;
}
static GpStatus enumerate(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, const GpRectF *src, INT unit, EnumProc cb, void *user, void *ia)
{
    GpMeta *m = meta_of(img);
    if (!g || !img || !dst || count != 3 || !src) return InvalidParameter;
    if (!m || !m->emf) return InvalidParameter;
    if (m->enumerating) return ObjectBusy;
    if (!cb) return InvalidParameter;
    const Gdi &gd = gdi();
    UINT n = gd.GetEnhMetaFileBits(m->emf, 0, nullptr);
    if (n < 88) return GenericError;
    BYTE *bits = (BYTE *)malloc(n);
    if (!bits) return OutOfMemory;
    if (gd.GetEnhMetaFileBits(m->emf, n, bits) != n) { free(bits); return GenericError; }
    DWORD hsize; memcpy(&hsize, &bits[4], 4);
    if (hsize < 88 || hsize > n) { free(bits); return GenericError; }   /* the copied header holds nBytes/nRecords (offsets 48, 52) */
    m->enumerating = true;
    m->played_size = 0; m->played_n = 0;
    __atomic_add_fetch(&((GpBitmap *)img)->busy, 1, __ATOMIC_ACQ_REL);   /* GdipDisposeImage from cb: ObjectBusy, not a UAF */
    for (size_t o = 0; o + 8 <= n;) {
        DWORD rt, rs;
        memcpy(&rt, &bits[o], 4); memcpy(&rs, &bits[o + 4], 4);
        if (rs < 8 || o + rs > n) break;
        if (!cb((INT)rt, 0, rs - 8, rs > 8 ? &bits[o + 8] : nullptr, user)) break;
        o += rs;
        if (rt == 14) break;
    }
    m->enumerating = false;
    __atomic_sub_fetch(&((GpBitmap *)img)->busy, 1, __ATOMIC_ACQ_REL);
    if (!m->played_size) { free(bits); return Ok; }
    /* the played records as an EMF: the original header, the records, EOF (header + 1 GiB + 20: no overflow) */
    DWORD eof[5] = { 14, 20, 0, 16, 20 };
    DWORD total = (DWORD)(hsize + m->played_size + 20), recs = m->played_n + 2;
    BYTE *emf = (BYTE *)malloc(total);
    if (!emf) { free(bits); m->played_size = 0; return OutOfMemory; }
    memcpy(emf, bits, hsize); free(bits);
    memcpy(emf + hsize, m->played, m->played_size);
    memcpy(emf + hsize + m->played_size, eof, 20);
    memcpy(&emf[48], &total, 4); memcpy(&emf[52], &recs, 4);
    m->played_size = 0;
    HANDLE e = gd.SetEnhMetaFileBits(total, emf);
    free(emf);
    if (!e) return GenericError;
    GpBitmap *pic = nullptr;
    GpStatus st = new_metafile(e, m->hdr, m->mtype, &pic);
    if (st != Ok) { gd.DeleteEnhMetaFile(e); return st; }
    /* src is in the metafile's coordinates: its pixels start at the frame's origin */
    REAL k = unit == UnitPixel ? 1 : unit_px(unit, m->hdr.DpiX);
    /* the header's pixels to the raster's (smaller where new_metafile capped it) */
    REAL rx = (REAL)pic->w / (REAL)std::max(m->hdr.Width, 1), ry = (REAL)pic->h / (REAL)std::max(m->hdr.Height, 1);
    auto draw = (GpStatus (WINAPI *)(GpGraphics *, GpImage *, const GpPointF *, INT, REAL, REAL, REAL, REAL, INT, void *, void *, void *))gp_api("gdiplus", "GdipDrawImagePointsRect");
    st = draw(g, pic, dst, 3, (src->X * k - m->hdr.X) * rx, (src->Y * k - m->hdr.Y) * ry, src->Width * k * rx, src->Height * k * ry, UnitPixel, ia, nullptr, nullptr);
    delete pic;
    return st;
}
namespace {
GpRectF whole(GpImage *img)
{
    GpMeta *m = meta_of(img);
    GpBitmap *b = (GpBitmap *)img;
    return m ? GpRectF{ (REAL)m->hdr.X, (REAL)m->hdr.Y, (REAL)b->w, (REAL)b->h } : GpRectF{};
}
/* a point: the picture at its size in the Graphics' page units (as DrawImage at a point) */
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
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestPoints(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, const GpRectF *src, INT unit, EnumProc cb, void *user, void *ia)
{
    return enumerate(g, img, dst, count, src, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestPointsI(GpGraphics *g, GpImage *img, const GpPoint *dst, INT count, const GpRect *src, INT unit, EnumProc cb, void *user, void *ia)
{
    if (!dst || count != 3 || !src) return InvalidParameter;
    GpPointF p[3] = { pf(dst[0]), pf(dst[1]), pf(dst[2]) };
    GpRectF s = rectf(src);
    return enumerate(g, img, p, 3, &s, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestRect(GpGraphics *g, GpImage *img, const GpRectF *dst, const GpRectF *src, INT unit, EnumProc cb, void *user, void *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF p[3]; rect_pts(*dst, p);
    return enumerate(g, img, p, 3, src, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestRectI(GpGraphics *g, GpImage *img, const GpRect *dst, const GpRect *src, INT unit, EnumProc cb, void *user, void *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpRectF d = rectf(dst), s = rectf(src);
    GpPointF p[3]; rect_pts(d, p);
    return enumerate(g, img, p, 3, &s, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestPoint(GpGraphics *g, GpImage *img, const GpPointF *dst, const GpRectF *src, INT unit, EnumProc cb, void *user, void *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpRectF d{ dst->X, dst->Y, src->Width, src->Height };
    GpPointF p[3]; rect_pts(d, p);
    return enumerate(g, img, p, 3, src, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileSrcRectDestPointI(GpGraphics *g, GpImage *img, const GpPoint *dst, const GpRect *src, INT unit, EnumProc cb, void *user, void *ia)
{
    if (!dst || !src) return InvalidParameter;
    GpPointF d = pf(*dst);
    GpRectF s = rectf(src);
    return tt_GdipEnumerateMetafileSrcRectDestPoint(g, img, &d, &s, unit, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestPoints(GpGraphics *g, GpImage *img, const GpPointF *dst, INT count, EnumProc cb, void *user, void *ia)
{
    GpRectF s = whole(img);
    return enumerate(g, img, dst, count, &s, UnitPixel, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestPointsI(GpGraphics *g, GpImage *img, const GpPoint *dst, INT count, EnumProc cb, void *user, void *ia)
{
    if (!dst || count != 3) return InvalidParameter;
    GpPointF p[3] = { pf(dst[0]), pf(dst[1]), pf(dst[2]) };
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestRect(GpGraphics *g, GpImage *img, const GpRectF *dst, EnumProc cb, void *user, void *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF p[3]; rect_pts(*dst, p);
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestRectI(GpGraphics *g, GpImage *img, const GpRect *dst, EnumProc cb, void *user, void *ia)
{
    if (!dst) return InvalidParameter;
    GpRectF d = rectf(dst);
    return tt_GdipEnumerateMetafileDestRect(g, img, &d, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestPoint(GpGraphics *g, GpImage *img, const GpPointF *dst, EnumProc cb, void *user, void *ia)
{
    if (!dst || !img) return InvalidParameter;
    GpPointF p[3]; at_point(g, img, *dst, p);
    return tt_GdipEnumerateMetafileDestPoints(g, img, p, 3, cb, user, ia);
}
static WINAPI GpStatus tt_GdipEnumerateMetafileDestPointI(GpGraphics *g, GpImage *img, const GpPoint *dst, EnumProc cb, void *user, void *ia)
{
    if (!dst) return InvalidParameter;
    GpPointF d = pf(*dst);
    return tt_GdipEnumerateMetafileDestPoint(g, img, &d, cb, user, ia);
}
/* Terminal Services client records: not part of any metafile Titania plays (Windows' own gdiplus answers NotImplemented
 * outside a terminal-services playback, too) */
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
