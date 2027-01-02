/*
 * GDI+ image extras: property items (EXIF/TIFF tags, PNG chunks, GIF extensions), RotateFlip, thumbnails, encoder
 * parameter lists, GDI DIBs and resources, cached bitmaps, palettes, histograms, format conversion, effects, image
 * items, multi-frame saving and the test/abort controls.
 *
 * Property items follow Windows (Wine's tests as the reference): TIFF and EXIF tags in file order with the EXIF, GPS
 * and interoperability IFDs flattened after IFD0, then the JPEG quantisation tables (PropertyTagLuminanceTable,
 * PropertyTagChrominanceTable); PNG tIME/tEXt/gAMA/cHRM/hIST in chunk order and then PixelUnit/PixelPerUnitX/Y;
 * GIF FrameDelay (one per frame), comment, LoopCount, GlobalPalette, IndexBackground and IndexTransparent of frame 0.
 */
#include "gdiplus_draw.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
struct PropertyItem_ { UINT id; ULONG length; WORD type; void *value; };

enum : UINT {
    PropertyTagImageDescription = 0x10e, PropertyTagEquipModel = 0x110, PropertyTagSoftwareUsed = 0x131,
    PropertyTagDateTime = 0x132, PropertyTagArtist = 0x13b, PropertyTagWhitePoint = 0x13e,
    PropertyTagPrimaryChromaticities = 0x13f, PropertyTagGamma = 0x301, PropertyTagImageTitle = 0x320,
    PropertyTagFrameDelay = 0x5100, PropertyTagLoopCount = 0x5101, PropertyTagGlobalPalette = 0x5102,
    PropertyTagIndexBackground = 0x5103, PropertyTagIndexTransparent = 0x5104, PropertyTagPixelUnit = 0x5110,
    PropertyTagPixelPerUnitX = 0x5111, PropertyTagPixelPerUnitY = 0x5112, PropertyTagPaletteHistogram = 0x5113,
    PropertyTagLuminanceTable = 0x5090, PropertyTagChrominanceTable = 0x5091, PropertyTagCopyright = 0x8298,
    PropertyTagExifUserComment = 0x9286,
};

bool add_prop(std::vector<GpProp> &out, UINT id, WORD type, const void *p, size_t n)
{
    GpProp g{ id, type, {} };
    if (n) {
        if (!tt::try_alloc_probe(n)) return false;
        g.v.assign((const BYTE *)p, (const BYTE *)p + n);
    }
    if (out.size() == out.capacity()) {
        size_t need = 0;
        size_t ncap = out.capacity() ? (out.capacity() <= SIZE_MAX / 2 ? out.capacity() * 2 : out.size() + 1) : 4;
        if (!tt::checked_mul(ncap, sizeof(GpProp), &need) || !tt::try_alloc_probe(need)) return false;
    }
    out.push_back(std::move(g));
    return true;
}

bool add_prop_guest(std::vector<GpProp> &out, UINT id, WORD type, const void *p, size_t n)
{
    if (n && (!p || !tt_mem_readable(p, n))) return false;
    GpProp g{ id, type, {} };
    if (n) {
        if (!tt::try_vec_grow(g.v, n)) return false;
        g.v.resize(n);
        if (!tt_peek_copy(g.v.data(), p, n)) return false;
    }
    size_t need = 0;
    if (!tt::checked_add(out.size(), (size_t)1, &need) || !tt::try_vec_grow(out, need)) return false;
    out.push_back(std::move(g));
    return true;
}

/* a metadata value as a property item: the PROPVARIANT types of Titania's IFD readers */
bool pv_to_prop(const PROPVARIANT &v, UINT id, std::vector<GpProp> &out)
{
    USHORT vt = v.vt & ~VT_VECTOR;
    bool vec = v.vt & VT_VECTOR;
    WORD type;
    UINT es;
    switch (vt) {
    case VT_UI1: type = PropertyTagTypeByte; es = 1; break;
    case VT_I1: type = PropertyTagTypeSByte; es = 1; break;
    case VT_UI2: type = PropertyTagTypeShort; es = 2; break;
    case VT_I2: type = PropertyTagTypeSShort; es = 2; break;
    case VT_UI4: type = PropertyTagTypeLong; es = 4; break;
    case VT_I4: type = PropertyTagTypeSLONG; es = 4; break;
    case VT_UI8: type = PropertyTagTypeRational; es = 8; break;
    case VT_I8: type = PropertyTagTypeSRational; es = 8; break;
    case VT_R4: type = PropertyTagTypeFloat; es = 4; break;
    case VT_R8: type = PropertyTagTypeDouble; es = 8; break;
    case VT_LPSTR: {
        if (vec || !v.pwszVal) return false;
        const char *s = (const char *)v.pwszVal;
        size_t len = 0, total = 0;
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &len) || !tt::checked_add(len, (size_t)1, &total)) return false;
        return add_prop_guest(out, id, PropertyTagTypeASCII, s, total);
    }
    case VT_BLOB:
        if (vec) return false;
        return add_prop_guest(out, id, PropertyTagTypeUndefined, v.blob.pBlobData, v.blob.cbSize);
    default: return false;
    }
    if (vec) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)v.blob.cbSize, (size_t)es, &bytes)) return false;
        return add_prop_guest(out, id, type, v.blob.pBlobData, bytes);
    }
    return add_prop(out, id, type, &v.uhVal, es);
}

void com_release_cb(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
void heap_free_cb(void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }
void pv_detach_clear(PROPVARIANT *v)
{
    if (!v || v->vt == VT_EMPTY) return;
    PROPVARIANT tmp = *v;
    memset(v, 0, sizeof(*v));
    if (!tt_unwind_ending) wic_pv_clear(&tmp);
}
void pv_heap_free_cb(void *x)
{
    if (!x || tt_unwind_ending) return;
    PROPVARIANT tmp = *(PROPVARIANT *)x;
    memset(x, 0, sizeof(PROPVARIANT));
    tt_heap_free(x);
    wic_pv_clear(&tmp);
}
void release_all(std::vector<IWICMetadataReader_ *> &v)
{
    while (!v.empty()) {
        IWICMetadataReader_ *m = v.back();
        v.pop_back();
        if (m && !tt_unwind_ending) tt::com_release_safe(m);
    }
}
template <class T> struct GpUnwindBox {
    T *p;
    tt::UnwindUndo u;
    static void drop(void *x)
    {
        auto *obj = static_cast<T *>(x);
        if (!obj || tt_unwind_ending) return;
        tt::UnwindUndo rearm(obj, drop, false);
        obj->drain();
        rearm.end();
        delete obj;
    }
    __attribute__((always_inline)) GpUnwindBox() : p(new (std::nothrow) T()), u(p, drop, false) {}
    __attribute__((always_inline)) ~GpUnwindBox()
    {
        u.back();
        if (p) p->drain();
        u.end();
        delete p;
        p = nullptr;
    }
    T *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    GpUnwindBox(const GpUnwindBox &) = delete;
    GpUnwindBox &operator=(const GpUnwindBox &) = delete;
};
struct GuardedMetaReaders {
    std::vector<IWICMetadataReader_ *> *v;
    tt::UnwindUndo u;
    static void drop(void *x)
    {
        auto *vec = static_cast<std::vector<IWICMetadataReader_ *> *>(x);
        if (!vec || tt_unwind_ending) return;
        tt::UnwindUndo rearm(vec, drop, false);
        release_all(*vec);
        rearm.end();
        delete vec;
    }
    __attribute__((always_inline)) GuardedMetaReaders()
        : v(new (std::nothrow) std::vector<IWICMetadataReader_ *>()), u(v, drop, false) {}
    __attribute__((always_inline)) ~GuardedMetaReaders()
    {
        u.back();
        if (v) release_all(*v);
        u.end();
        delete v;
        v = nullptr;
    }
    void release_now() { if (v) release_all(*v); }
    GuardedMetaReaders(const GuardedMetaReaders &) = delete;
    GuardedMetaReaders &operator=(const GuardedMetaReaders &) = delete;
};

/* every reader of a block reader (frame or decoder), appended to caller's unwind-guarded vector */
void blocks_of(tt::IUnknown *u, std::vector<IWICMetadataReader_ *> &r)
{
    release_all(r);
    IWICMetadataBlockReader_ *br = nullptr;
    if (!u || !tt_probe_com_slots(u, { 0 })) return;
    HRESULT qhr;
    GUID iid_br = IID_IWICMetadataBlockReader;
    asm volatile("" : "+m"(iid_br));
    { tt::AppCall app; qhr = u->QueryInterface(iid_br, (void **)&br); }
    if (qhr != S_OK || !br) return;
    tt::CallRefs refs;
    refs.hold(br, com_release_cb);
    if (!tt_probe_com_slots(br, { 4, 5 })) return;
    UINT n = 0;
    { tt::AppCall app; br->GetCount(&n); }
    for (UINT i = 0; i < n; i++) {
        IWICMetadataReader_ *m = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = br->GetReaderByIndex(i, &m); }
        if (ghr == S_OK && m) {
            size_t need = 0;
            if (tt::checked_add(r.size(), (size_t)1, &need) && tt::try_vec_grow(r, need))
                r.push_back(m);
            else
                tt::com_release_safe(m);
        }
    }
}
GUID format_of(IWICMetadataReader_ *m)
{
    GUID g{};
    if (!m || !tt_probe_com_slots(m, { 3 })) return g;
    { tt::AppCall app; m->GetMetadataFormat(&g); }
    return g;
}
/* the value of a named item ("Delay"): stage id/name/out in <2 GiB guest heap under UnwindUndo */
bool named_value(IWICMetadataReader_ *m, const char16_t *name, PROPVARIANT *v)
{
    if (v) memset(v, 0, sizeof *v);
    if (!m || !name || !v || !tt_probe_com_slots(m, { 7 })) return false;
    size_t len = 0;
    while (name[len]) len++;
    size_t str_bytes = 0, id_bytes = 0;
    if (!tt::checked_mul(len + 1, sizeof(WCHAR), &str_bytes) ||
        !tt::checked_add(sizeof(PROPVARIANT), str_bytes, &id_bytes))
        return false;
    void *id_buf = tt_heap_alloc(id_bytes, true);
    if (!id_buf) return false;
    tt::UnwindUndo u_id(id_buf, heap_free_cb, false);
    auto *pv_out = (PROPVARIANT *)tt_heap_alloc(sizeof(PROPVARIANT), true);
    if (!pv_out) { u_id.end(); tt_heap_free(id_buf); return false; }
    tt::UnwindUndo u_pv(pv_out, pv_heap_free_cb, false);
    auto *id = (PROPVARIANT *)id_buf;
    auto *wname = (WCHAR *)((BYTE *)id_buf + sizeof(PROPVARIANT));
    memcpy(wname, name, str_bytes);
    id->vt = VT_LPWSTR;
    id->pwszVal = wname;
    HRESULT hr;
    { tt::AppCall app; hr = m->GetValue(nullptr, id, pv_out); }
    if (hr == S_OK) {
        *v = *pv_out;
        memset(pv_out, 0, sizeof(*pv_out));
    } else {
        pv_detach_clear(pv_out);
    }
    u_pv.end();
    tt_heap_free(pv_out);
    u_id.end();
    tt_heap_free(id_buf);
    return hr == S_OK;
}

/* an IFD reader's items, nested IFDs (EXIF, GPS, interoperability) flattened after it */
void ifd_props(IWICMetadataReader_ *m, std::vector<GpProp> &out, int depth)
{
    if (!m || !tt_probe_com_slots(m, { 5, 6 })) return;
    struct IfdState {
        std::vector<IWICMetadataReader_ *> subs;
        PROPVARIANT *gpv = nullptr;   /* [0]=id, [1]=v (< 2 GiB guest heap) */
        void drain()
        {
            if (gpv) {
                pv_detach_clear(&gpv[1]);
                pv_detach_clear(&gpv[0]);
            }
            release_all(subs);
        }
        ~IfdState()
        {
            drain();
            if (gpv && !tt_unwind_ending) { tt_heap_free(gpv); gpv = nullptr; }
        }
    };
    GpUnwindBox<IfdState> st;
    if (!st) return;
    st->gpv = (PROPVARIANT *)tt_heap_alloc(2 * sizeof(PROPVARIANT), true);
    if (!st->gpv) return;
    UINT n = 0;
    { tt::AppCall app; m->GetCount(&n); }
    for (UINT i = 0; i < n; i++) {
        pv_detach_clear(&st->gpv[1]);
        pv_detach_clear(&st->gpv[0]);
        HRESULT ghr;
        { tt::AppCall app; ghr = m->GetValueByIndex(i, nullptr, &st->gpv[0], &st->gpv[1]); }
        if (ghr != S_OK) continue;
        if (st->gpv[0].vt == VT_UI2) {
            if (st->gpv[1].vt == VT_UNKNOWN && st->gpv[1].punkVal && depth < 3) {
                if (tt_probe_com_slots(st->gpv[1].punkVal, { 0 })) {
                    IWICMetadataReader_ *sub = nullptr;
                    HRESULT qhr;
                    GUID iid_unk = IID_IUnknown;
                    asm volatile("" : "+m"(iid_unk));
                    { tt::AppCall app; qhr = ((tt::IUnknown *)st->gpv[1].punkVal)->QueryInterface(iid_unk, (void **)&sub); }
                    if (qhr == S_OK && sub) {
                        size_t need = 0;
                        if (tt::checked_add(st->subs.size(), (size_t)1, &need) && tt::try_vec_grow(st->subs, need))
                            st->subs.push_back(sub);
                        else
                            tt::com_release_safe(sub);
                    }
                }
            } else pv_to_prop(st->gpv[1], (USHORT)st->gpv[0].uhVal, out);
        }
        pv_detach_clear(&st->gpv[1]);
        pv_detach_clear(&st->gpv[0]);
    }
    for (size_t i = 0; i < st->subs.size(); i++) {
        IWICMetadataReader_ *s = st->subs[i];
        st->subs[i] = nullptr;
        if (!s) continue;
        tt::CallRefs sref;
        sref.hold(s, com_release_cb);
        ifd_props(s, out, depth + 1);
    }
}

inline uint32_t be32(const BYTE *p) { return tt_rd32_be(p); }

/* the JPEG quantisation tables 0 and 1 as 64 shorts in natural (row) order */
void jpeg_tables(const BYTE *p, size_t n, std::vector<GpProp> &out)
{
    static const BYTE zigzag[64] = { 0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48,
        41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
        52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63 };
    USHORT tab[2][64];
    bool have[2] = {};
    for (size_t o = 2; o + 4 <= n && p[o] == 0xff;) {
        BYTE mk = p[o + 1];
        if (mk == 0xd8 || (mk >= 0xd0 && mk <= 0xd7) || mk == 0x01 || mk == 0xff) { o += mk == 0xff ? 1 : 2; continue; }
        if (mk == 0xda || mk == 0xd9) break;
        size_t len = (size_t)p[o + 2] << 8 | p[o + 3];
        if (len < 2 || o + 2 + len > n) break;
        if (mk == 0xdb) {
            for (size_t q = o + 4, e = o + 2 + len; q < e;) {
                BYTE pq = p[q] >> 4, tq = p[q] & 15;
                size_t sz = pq ? 128 : 64;
                if (q + 1 + sz > e) break;
                if (tq < 2) {
                    for (int i = 0; i < 64; i++)
                        tab[tq][zigzag[i]] = pq ? (USHORT)(p[q + 1 + 2 * i] << 8 | p[q + 2 + 2 * i]) : p[q + 1 + i];
                    have[tq] = true;
                }
                q += 1 + sz;
            }
        }
        o += 2 + len;
    }
    if (have[0]) add_prop(out, PropertyTagLuminanceTable, PropertyTagTypeShort, tab[0], 128);
    if (have[1]) add_prop(out, PropertyTagChrominanceTable, PropertyTagTypeShort, tab[1], 128);
}

void png_props(const BYTE *p, size_t n, std::vector<GpProp> &out)
{
    static const struct { const char *key; UINT id; } keys[] = {
        { "Title", PropertyTagImageTitle }, { "Author", PropertyTagArtist }, { "Description", PropertyTagImageDescription },
        { "Copyright", PropertyTagCopyright }, { "Software", PropertyTagSoftwareUsed }, { "Source", PropertyTagEquipModel },
        { "Comment", PropertyTagExifUserComment },
    };
    bool seen_text[7] = {}, gamma = false, chrm = false, time = false, hist = false;
    uint32_t ppx = 0, ppy = 0;
    for (size_t o = 8; o + 12 <= n;) {
        uint32_t len = be32(p + o);
        if (o + 12 + (uint64_t)len > n) break;
        const BYTE *t = p + o + 4, *d = t + 4;
        if (!memcmp(t, "IDAT", 4) || !memcmp(t, "IEND", 4)) { if (!memcmp(t, "IEND", 4)) break; }
        else if (!memcmp(t, "tEXt", 4)) {
            const BYTE *z = (const BYTE *)memchr(d, 0, len);
            if (z) for (int k = 0; k < 7; k++)
                if (!seen_text[k] && (size_t)(z - d) == strlen(keys[k].key) && !memcmp(d, keys[k].key, z - d)) {
                    seen_text[k] = true;
                    std::vector<BYTE> s(z + 1, d + len);
                    s.push_back(0);
                    add_prop(out, keys[k].id, PropertyTagTypeASCII, s.data(), s.size());
                }
        } else if (!memcmp(t, "gAMA", 4) && len >= 4 && !gamma) {
            gamma = true;
            uint32_t r[2] = { 100000, be32(d) };
            add_prop(out, PropertyTagGamma, PropertyTagTypeRational, r, 8);
        } else if (!memcmp(t, "cHRM", 4) && len >= 32 && !chrm) {
            chrm = true;
            uint32_t w[4] = { be32(d), 100000, be32(d + 4), 100000 }, c[12];
            for (int i = 0; i < 6; i++) { c[2 * i] = be32(d + 8 + 4 * i); c[2 * i + 1] = 100000; }
            add_prop(out, PropertyTagWhitePoint, PropertyTagTypeRational, w, 16);
            add_prop(out, PropertyTagPrimaryChromaticities, PropertyTagTypeRational, c, 48);
        } else if (!memcmp(t, "tIME", 4) && len >= 7 && !time) {
            time = true;
            char s[24];
            snprintf(s, sizeof s, "%04u:%02u:%02u %02u:%02u:%02u", (unsigned)(d[0] << 8 | d[1]), d[2] % 100u, d[3] % 100u, d[4] % 100u, d[5] % 100u, d[6] % 100u);
            add_prop(out, PropertyTagDateTime, PropertyTagTypeASCII, s, 20);
        } else if (!memcmp(t, "hIST", 4) && len >= 2 && !hist) {
            hist = true;
            std::vector<USHORT> h(len / 2);
            for (size_t i = 0; i < h.size(); i++) h[i] = (USHORT)(d[2 * i] << 8 | d[2 * i + 1]);
            add_prop(out, PropertyTagPaletteHistogram, PropertyTagTypeShort, h.data(), h.size() * 2);
        } else if (!memcmp(t, "pHYs", 4) && len >= 9) {
            /* Windows: the pixels per metre when the unit is the metre, else 0 */
            if (d[8] == 1) { ppx = be32(d); ppy = be32(d + 4); }
        }
        o += 12 + len;
    }
    BYTE unit = 1;
    add_prop(out, PropertyTagPixelUnit, PropertyTagTypeByte, &unit, 1);
    add_prop(out, PropertyTagPixelPerUnitX, PropertyTagTypeLong, &ppx, 4);
    add_prop(out, PropertyTagPixelPerUnitY, PropertyTagTypeLong, &ppy, 4);
}

/* a GIF metadata item as a small integer (Delay, TransparentColorIndex) */
bool small_int(IWICMetadataReader_ *m, const char16_t *name, LONG *out)
{
    PROPVARIANT v;
    if (!named_value(m, name, &v)) return false;
    bool ok = v.vt == VT_UI1 || v.vt == VT_UI2 || v.vt == VT_BOOL;
    if (ok) *out = v.vt == VT_UI1 ? (BYTE)v.uhVal : v.vt == VT_BOOL ? (v.boolVal != 0) : (USHORT)v.uhVal;
    wic_pv_clear(&v);
    return ok;
}

void gif_props(IWICBitmapDecoder_ *dec, std::vector<GpProp> &out)
{
    UINT frames = 0;
    dec->GetFrameCount(&frames);
    /* a frame without a graphic control extension repeats the previous delay (Windows) */
    tt::BoxVec<LONG> delay;
    if (!delay.v || !tt::try_vec_grow(*delay.v, frames)) return;
    delay.v->resize(frames);
    LONG d = 0, transparent = -1;
    GuardedMetaReaders bl;
    if (!bl.v) return;
    tt::CallRefs refs;
    for (UINT i = 0; i < frames; i++) {
        IWICBitmapFrameDecode_ *f = nullptr;
        if (dec->GetFrame(i, &f) == S_OK && f) {
            refs.hold(f, com_release_cb);
            blocks_of(f, *bl.v);
            for (auto *m : *bl.v) if (format_of(m) == GUID_MetadataFormatGCE) {
                small_int(m, u"Delay", &d);
                LONG flag = 0, idx = 0;
                if (i == 0 && small_int(m, u"TransparencyFlag", &flag) && flag && small_int(m, u"TransparentColorIndex", &idx)) transparent = idx;
            }
            bl.release_now();
            refs.undo(f);
        }
        (*delay.v)[i] = d;
    }
    add_prop(out, PropertyTagFrameDelay, PropertyTagTypeLong, delay.v->data(), delay.v->size() * 4);
    blocks_of(dec, *bl.v);
    bool comment = false, loop = false, gct = false;
    LONG bg = 0;
    SHORT loops = 1;
    for (auto *m : *bl.v) {
        GUID g = format_of(m);
        PROPVARIANT v{};
        if (g == GUID_MetadataFormatGifComment && !comment && named_value(m, u"TextEntry", &v)) {
            comment = pv_to_prop(v, PropertyTagExifUserComment, out);
            pv_detach_clear(&v);
        } else if (g == GUID_MetadataFormatAPE && !loop && named_value(m, u"Application", &v)) {
            BYTE app_id[11] = {};
            bool netscape = v.vt == (VT_VECTOR | VT_UI1) && v.blob.cbSize == 11 && v.blob.pBlobData &&
                tt_peek_copy(app_id, v.blob.pBlobData, 11) &&
                (!memcmp(app_id, "NETSCAPE2.0", 11) || !memcmp(app_id, "ANIMEXTS1.0", 11));
            pv_detach_clear(&v);
            if (netscape && named_value(m, u"Data", &v)) {
                BYTE d4[4] = {};
                if (v.vt == (VT_VECTOR | VT_UI1) && v.blob.cbSize >= 4 && v.blob.pBlobData &&
                    tt_peek_copy(d4, v.blob.pBlobData, 4) && d4[0] == 3 && d4[1] == 1) {
                    loops = (SHORT)(d4[2] | d4[3] << 8);
                    loop = true;
                }
                pv_detach_clear(&v);
            }
        } else if (g == GUID_MetadataFormatLSD) {
            LONG flag = 0;
            if (small_int(m, u"GlobalColorTableFlag", &flag) && flag) { gct = true; small_int(m, u"BackgroundColorIndex", &bg); }
        }
    }
    bl.release_now();
    if (!comment) {
        /* comments may sit at frame level */
    }
    add_prop(out, PropertyTagLoopCount, PropertyTagTypeShort, &loops, 2);
    if (gct) {
        IWICPalette_ *p = nullptr;
        std::vector<WICColor> pal;
        if (wic_create_palette(&p) == S_OK && p) {
            refs.hold(p, com_release_cb);
            if (dec->CopyPalette(p) == S_OK) pal = wic_palette_get(p);
            refs.undo(p);
        }
        if (!pal.empty()) {
            std::vector<BYTE> rgb(pal.size() * 3);
            for (size_t i = 0; i < pal.size(); i++) { rgb[3 * i] = (BYTE)(pal[i] >> 16); rgb[3 * i + 1] = (BYTE)(pal[i] >> 8); rgb[3 * i + 2] = (BYTE)pal[i]; }
            add_prop(out, PropertyTagGlobalPalette, PropertyTagTypeByte, rgb.data(), rgb.size());
        }
        BYTE b = (BYTE)bg;
        add_prop(out, PropertyTagIndexBackground, PropertyTagTypeByte, &b, 1);
    }
    if (transparent >= 0) { BYTE t = (BYTE)transparent; add_prop(out, PropertyTagIndexTransparent, PropertyTagTypeByte, &t, 1); }
}
}

void gp_read_props(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b)
{
    struct ReadPropsState {
        std::vector<GpProp> out;
        std::shared_ptr<wic_bytes> raw;
        PROPVARIANT *gpv = nullptr;   /* [0]=id, [1]=v (< 2 GiB guest heap) */
        void drain()
        {
            if (gpv) {
                pv_detach_clear(&gpv[1]);
                pv_detach_clear(&gpv[0]);
            }
        }
        ~ReadPropsState()
        {
            drain();
            if (gpv && !tt_unwind_ending) { tt_heap_free(gpv); gpv = nullptr; }
        }
    };
    GpUnwindBox<ReadPropsState> st;
    if (!st) return;
    st->raw = wic_decoder_bytes(dec);
    if (b->raw == ImageFormatGIF) gif_props(dec, st->out);
    else if (b->raw == ImageFormatPNG) { if (st->raw) png_props(st->raw->p, st->raw->n, st->out); }
    else if (b->raw == ImageFormatTIFF || b->raw == ImageFormatJPEG) {
        st->gpv = (PROPVARIANT *)tt_heap_alloc(2 * sizeof(PROPVARIANT), true);
        if (!st->gpv) return;
        tt::CallRefs refs;
        IWICBitmapFrameDecode_ *f = nullptr;
        if (dec->GetFrame(index, &f) == S_OK && f) {
            refs.hold(f, com_release_cb);
            GuardedMetaReaders bl;
            if (bl.v) {
                blocks_of(f, *bl.v);
                for (auto *m : *bl.v) {
                    GUID g = format_of(m);
                    if (g == GUID_MetadataFormatIfd) ifd_props(m, st->out, 0);
                    else if (g == GUID_MetadataFormatApp1 && tt_probe_com_slots(m, { 6 })) {
                        /* APP1: one item whose value is the IFD0 reader */
                        pv_detach_clear(&st->gpv[1]);
                        pv_detach_clear(&st->gpv[0]);
                        HRESULT ghr;
                        { tt::AppCall app; ghr = m->GetValueByIndex(0, nullptr, &st->gpv[0], &st->gpv[1]); }
                        if (ghr == S_OK && st->gpv[1].vt == VT_UNKNOWN && st->gpv[1].punkVal &&
                            tt_probe_com_slots(st->gpv[1].punkVal, { 0 })) {
                            IWICMetadataReader_ *ifd = nullptr;
                            HRESULT qhr;
                            GUID iid_unk = IID_IUnknown;
                            asm volatile("" : "+m"(iid_unk));
                            { tt::AppCall app; qhr = ((tt::IUnknown *)st->gpv[1].punkVal)->QueryInterface(iid_unk, (void **)&ifd); }
                            if (qhr == S_OK && ifd) {
                                refs.hold(ifd, com_release_cb);
                                ifd_props(ifd, st->out, 0);
                                refs.undo(ifd);
                            }
                        }
                        pv_detach_clear(&st->gpv[1]);
                        pv_detach_clear(&st->gpv[0]);
                    }
                }
                bl.release_now();
            }
            refs.undo(f);
        }
        if (b->raw == ImageFormatJPEG && st->raw) jpeg_tables(st->raw->p, st->raw->n, st->out);
    }
    b->props = std::move(st->out);
}

/* ================================================================== property items */
static size_t props_total(const GpImage *img)
{
    size_t t = 0;
    for (const GpProp &p : img->props) t += sizeof(PropertyItem_) + p.v.size();
    return t;
}
static const GpProp *find_prop(const GpImage *img, UINT id)
{
    for (const GpProp &p : img->props) if (p.id == id) return &p;
    return nullptr;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPropertyCount(GpImage *img, UINT *n)
{
    if (!img || !n) return InvalidParameter;
    UINT cnt = (UINT)img->props.size();
    return tt_probe_poke_copy(n, &cnt, sizeof cnt) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetPropertyIdList(GpImage *img, UINT n, UINT *list)
{
    if (!img || !list) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    if (n != img->props.size()) return InvalidParameter;
    if (n && !tt_probe_write_array(list, n, sizeof(UINT))) return InvalidParameter;
    for (UINT i = 0; i < n; i++) if (!tt_poke(list + i, img->props[i].id)) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPropertyItemSize(GpImage *img, UINT id, UINT *size)
{
    if (!img || !size) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    const GpProp *p = find_prop(img, id);
    if (!p) return PropertyNotFound;
    UINT sz = (UINT)(sizeof(PropertyItem_) + p->v.size());
    return tt_probe_poke_copy(size, &sz, sizeof sz) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetPropertyItem(GpImage *img, UINT id, UINT size, PropertyItem_ *item)
{
    if (!img || !item) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    const GpProp *p = find_prop(img, id);
    if (!p) return PropertyNotFound;
    if (size != sizeof(PropertyItem_) + p->v.size()) return GenericError;
    if (!tt_mem_writable(item, size)) return InvalidParameter;
    PropertyItem_ hdr{ p->id, (ULONG)p->v.size(), p->type, item + 1 };
    if (!tt_poke_copy(item, &hdr, sizeof(hdr))) return InvalidParameter;
    if (!p->v.empty() && !tt_poke_copy(item + 1, p->v.data(), p->v.size())) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPropertySize(GpImage *img, UINT *size, UINT *n)
{
    if (!img || !size || !n) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    UINT sz = (UINT)props_total(img), cnt = (UINT)img->props.size();
    return (tt_probe_poke_copy(size, &sz, sizeof sz) && tt_probe_poke_copy(n, &cnt, sizeof cnt)) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetAllPropertyItems(GpImage *img, UINT size, UINT n, PropertyItem_ *items)
{
    if (!img || !items) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    if (n != img->props.size() || size != props_total(img)) return InvalidParameter;
    if (!n) return GenericError;   /* Windows: nothing to return */
    if (!tt_mem_writable(items, size)) return InvalidParameter;
    BYTE *val = (BYTE *)(items + n);
    for (UINT i = 0; i < n; i++) {
        const GpProp &p = img->props[i];
        PropertyItem_ hdr{ p.id, (ULONG)p.v.size(), p.type, val };
        if (!tt_poke_copy(items + i, &hdr, sizeof(hdr))) return InvalidParameter;
        if (!p.v.empty() && !tt_poke_copy(val, p.v.data(), p.v.size())) return InvalidParameter;
        val += p.v.size();
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipSetPropertyItem(GpImage *img, const PropertyItem_ *item)
{
    PropertyItem_ snap;
    if (!img || !item || !tt_peek_copy(&snap, item, sizeof(snap))) return InvalidParameter;
    if (snap.length && !snap.value) return InvalidParameter;
    if (snap.length > UINT32_MAX - (UINT)sizeof(PropertyItem_)) return OutOfMemory;
    if (snap.length && !tt_mem_readable(snap.value, snap.length)) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    if (snap.type < PropertyTagTypeByte || snap.type > PropertyTagTypeDouble) return InvalidParameter;
    GpProp np{ snap.id, snap.type, {} };
    if (snap.length) {
        if (!tt::try_alloc_probe(snap.length)) return OutOfMemory;
        np.v.resize(snap.length);
        if (!tt_peek_copy(np.v.data(), snap.value, snap.length)) return InvalidParameter;
    }
    for (GpProp &p : img->props) if (p.id == snap.id) { p = std::move(np); return Ok; }
    if (img->props.size() == img->props.capacity()) {
        size_t need = 0;
        size_t ncap = img->props.capacity() ? (img->props.capacity() <= SIZE_MAX / 2 ? img->props.capacity() * 2 : img->props.size() + 1) : 4;
        if (!tt::checked_mul(ncap, sizeof(GpProp), &need) || !tt::try_alloc_probe(need)) return OutOfMemory;
    }
    img->props.push_back(std::move(np));
    return Ok;
}
static WINAPI GpStatus tt_GdipRemovePropertyItem(GpImage *img, UINT id)
{
    if (!img) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    for (size_t i = 0; i < img->props.size(); i++)
        if (img->props[i].id == id) { img->props.erase(img->props.begin() + i); return Ok; }
    return PropertyNotFound;
}

/* ================================================================== RotateFlip */
enum { RotateNoneFlipNone, Rotate90FlipNone, Rotate180FlipNone, Rotate270FlipNone, RotateNoneFlipX, Rotate90FlipX,
       Rotate180FlipX, Rotate270FlipX };
static inline UINT get_px(const BYTE *row, UINT x, UINT bpp)
{
    switch (bpp) {
    case 1: return row[x >> 3] >> (7 - (x & 7)) & 1;
    case 4: return row[x >> 1] >> (x & 1 ? 0 : 4) & 15;
    default: return row[x];
    }
}
static inline void put_px(BYTE *row, UINT x, UINT bpp, UINT v)
{
    switch (bpp) {
    case 1: { BYTE m = (BYTE)(0x80 >> (x & 7)); row[x >> 3] = v ? row[x >> 3] | m : row[x >> 3] & ~m; break; }
    case 4: { int s = x & 1 ? 0 : 4; row[x >> 1] = (BYTE)((row[x >> 1] & ~(15 << s)) | (v & 15) << s); break; }
    default: row[x] = (BYTE)v;
    }
}
static WINAPI GpStatus tt_GdipImageRotateFlip(GpImage *img, INT type)
{
    if (!img || type < RotateNoneFlipNone || type > Rotate270FlipX) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    GpBitmap *b = (GpBitmap *)img;
    if (b->locked) return WrongState;
    if (__atomic_load_n(&b->busy, __ATOMIC_ACQUIRE)) return ObjectBusy;
    if (type == RotateNoneFlipNone) return Ok;
    /* as a 3-bit transform: rotation r (quarter turns clockwise) after an optional flip of x */
    UINT r = type & 3;
    bool flipx = type >= RotateNoneFlipX;
    UINT sw = b->w, sh = b->h, dw = r & 1 ? sh : sw, dh = r & 1 ? sw : sh;
    UINT bpp = b->pf->bpp;
    uint64_t dstride = 0;
    size_t n;
    if (!tt_dib_stride(dw, bpp, &dstride) || dstride > 0x7fffffff || !wic_alloc_size(dstride, dh, 1, &n)) return OutOfMemory;
    BYTE *dst = (BYTE *)calloc(1, n ? n : 1);
    if (!dst) return OutOfMemory;
    UINT bytes = bpp >= 8 ? bpp / 8 : 0;
    for (UINT y = 0; y < dh; y++) {
        BYTE *drow = dst + (size_t)y * dstride;
        for (UINT x = 0; x < dw; x++) {
            /* the source pixel of destination (x, y): undo the rotation, then the flip */
            UINT sx, sy;
            switch (r) {
            case 0: sx = x; sy = y; break;
            case 1: sx = y; sy = sh - 1 - x; break;
            case 2: sx = sw - 1 - x; sy = sh - 1 - y; break;
            default: sx = sw - 1 - y; sy = x; break;
            }
            if (flipx) sx = sw - 1 - sx;
            const BYTE *srow = b->bits + (intptr_t)sy * b->stride;
            if (bytes) memcpy(drow + (size_t)x * bytes, srow + (size_t)sx * bytes, bytes);
            else put_px(drow, x, bpp, get_px(srow, sx, bpp));
        }
    }
    GpPxBuf *new_own = GpPxBuf::wrap(dst);
    if (!new_own) return OutOfMemory;
    GpPxBuf *old_own = nullptr, *old_pbgra = nullptr;
    {
        tt::ScopedLock lk(b->pbgra_mu);
        old_own = b->own_buf; old_pbgra = b->pbgra_buf;
        b->pbgra_buf = nullptr;
        __atomic_store_n(&b->pbgra_valid, false, __ATOMIC_RELEASE);
        b->own_buf = new_own; b->bits = new_own->data;
        b->stride = (INT)dstride;
        b->w = dw; b->h = dh;
    }
    if (old_own) old_own->release();
    if (old_pbgra) old_pbgra->release();
    if (b->dec) { b->dec->Release(); b->dec = nullptr; }
    b->frames = 1; b->active = 0;
    b->raw = ImageFormatMemoryBMP;
    if (r & 1) std::swap(b->dpix, b->dpiy);
    return Ok;
}

/* ================================================================== thumbnails */
typedef BOOL (WINAPI *ThumbAbort)(void *);
static WINAPI GpStatus tt_GdipGetImageThumbnail(GpImage *img, UINT w, UINT h, GpImage **out, ThumbAbort, void *)
{
    if (!img || !out) return InvalidParameter;
    if (img->type == ImageTypeBitmap) {
        PixelFormat fmt = ((GpBitmap *)img)->fmt;
        if (fmt == PF_16bppGrayScale || fmt == PF_32bppCMYK) return OutOfMemory;
    }
    if (!w) w = 120;
    if (!h) h = 120;
    if (w > 0x7fffffff || h > 0x7fffffff) return InvalidParameter;
    GpBitmap *t = nullptr;
    GpStatus st = gp_bitmap_new(w, h, PF_32bppPARGB, &t);
    if (st != Ok) return st;
    UINT sw = 0, sh = 0;
    reinterpret_cast<GpStatus (WINAPI *)(GpImage *, UINT *)>(GP_API("gdiplus", "GdipGetImageWidth"))(img, &sw);
    reinterpret_cast<GpStatus (WINAPI *)(GpImage *, UINT *)>(GP_API("gdiplus", "GdipGetImageHeight"))(img, &sh);
    GpGraphics *g = nullptr;
    st = reinterpret_cast<GpStatus (WINAPI *)(GpImage *, GpGraphics **)>(GP_API("gdiplus", "GdipGetImageGraphicsContext"))(t, &g);
    if (st == Ok) {
        /* Windows draws the thumbnail with high quality bicubic filtering */
        reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *, INT)>(GP_API("gdiplus", "GdipSetInterpolationMode"))(g, 7 /* HighQualityBicubic */);
        reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *, INT)>(GP_API("gdiplus", "GdipSetPixelOffsetMode"))(g, 4 /* Half */);
        st = reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *, GpImage *, INT, INT, INT, INT, INT, INT, INT, INT, INT, void *, void *, void *)>
            (GP_API("gdiplus", "GdipDrawImageRectRectI"))(g, img, 0, 0, (INT)w, (INT)h, 0, 0, (INT)sw, (INT)sh, UnitPixel, nullptr, nullptr, nullptr);
        reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *)>(GP_API("gdiplus", "GdipDeleteGraphics"))(g);
    }
    if (st != Ok) { gp_bitmap_destroy(t); return st; }
    t->dpix = img->dpix; t->dpiy = img->dpiy;
    if (!tt_probe_poke_copy(out, &t, sizeof t)) { gp_bitmap_destroy(t); return InvalidParameter; }
    return Ok;
}

/* ================================================================== encoder parameters */
namespace {
TT_GUID(EncoderTransformation, 0x8d0eb2d1, 0xa58e, 0x4ea8, 0xaa, 0x14, 0x10, 0x80, 0x74, 0xb7, 0xb6, 0xf9);
TT_GUID(EncoderQuality_, 0x1d5be4b5, 0xfa4a, 0x452d, 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb);
TT_GUID(EncoderLuminanceTable, 0xedb33bce, 0x0266, 0x4a77, 0xb9, 0x04, 0x27, 0x21, 0x60, 0x99, 0xe7, 0x17);
TT_GUID(EncoderChrominanceTable, 0xf2e455dc, 0x09b3, 0x4316, 0x82, 0x60, 0x67, 0x6a, 0xda, 0x32, 0x48, 0x1c);
TT_GUID(EncoderCompression_, 0xe09d739d, 0xccd4, 0x44ee, 0x8e, 0xba, 0x3f, 0xbf, 0x8b, 0xe4, 0xfc, 0x58);
TT_GUID(EncoderColorDepth_, 0x66087055, 0xad66, 0x4c7c, 0x9a, 0x18, 0x38, 0xa2, 0x31, 0x0b, 0x83, 0x37);
TT_GUID(EncoderSaveFlag, 0x292266fc, 0xac40, 0x47bf, 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde);
TT_GUID(EncoderImageItems, 0x63875e13, 0x1f1d, 0x45ab, 0x91, 0x95, 0xa2, 0x9b, 0x60, 0x66, 0xa6, 0x50);
struct EncParam { GUID Guid; ULONG NumberOfValues, Type; void *Value; };
struct EncParams { UINT Count; EncParam Parameter[1]; };
enum { EncoderParameterValueTypeShort = 3, EncoderParameterValueTypeLong = 4, EncoderParameterValueTypeLongRange = 6,
       EncoderParameterValueTypePointer = 9 };
/* GDI+ 1.1 encoder parameter lists (verified on Win11 26100 S142-RP-05):
 * JPEG: Transformation (5), Quality (0-100), LuminanceTable, ChrominanceTable, ImageItems (200B x64 / 172B x86).
 * TIFF: Compression (5), ColorDepth (5), SaveFlag (MultiFrame, Flush), ImageItems (184B x64 / 164B x86).
 * GIF: SaveFlag (MultiFrame), ImageItems (80B x64 / 64B x86).
 * PNG: ImageItems alone (40B x64 / 32B x86).
 * BMP: NotImplemented with *size = 0 (pinned in tests/gdiplusext.c and S142-RP-05). */
const ULONG jpeg_transforms[5] = { 13, 14, 15, 16, 17 };   /* EncoderValueTransformRotate90 .. TransformFlipVertical */
const ULONG jpeg_quality[2] = { 0, 100 };
const ULONG tiff_compressions[5] = { 2, 3, 4, 5, 6 };      /* LZW, CCITT3, CCITT4, Rle, None */
const ULONG tiff_color_depths[5] = { 1, 4, 8, 24, 32 };
const ULONG tiff_save_flags[2] = { 18, 20 };               /* EncoderValueMultiFrame, EncoderValueFlush */
const ULONG gif_save_flags[1] = { 18 };                    /* EncoderValueMultiFrame */
/* parameters of this encoder's list, 0: none (NotImplemented) */
UINT enc_param_count(const GUID &c)
{
    if (c == GUID_ContainerFormatJpeg) return 5;
    if (c == GUID_ContainerFormatTiff) return 4;
    if (c == GUID_ContainerFormatGif) return 2;
    if (c == GUID_ContainerFormatPng) return 1;
    return 0;
}
size_t enc_param_size(UINT n)
{
    size_t extra = n == 5 ? sizeof jpeg_transforms + sizeof jpeg_quality
                 : n == 4 ? sizeof tiff_compressions + sizeof tiff_color_depths + sizeof tiff_save_flags
                 : n == 2 ? sizeof gif_save_flags
                 : 0;
    size_t raw = offsetof(EncParams, Parameter) + n * sizeof(EncParam) + extra;
    return (raw + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
}
}
static WINAPI GpStatus tt_GdipGetEncoderParameterListSize(GpImage *img, const GUID *clsid, UINT *size)
{
    if (!img || !clsid || !size) return InvalidParameter;
    const GUID *c = gp_encoder_container(*clsid);
    if (!c) return FileNotFound;   /* no such encoder (inferred) */
    if (!tt_mem_writable(size, sizeof *size)) return InvalidParameter;
    UINT n = enc_param_count(*c);
    if (!n) { *size = 0; return NotImplemented; }
    *size = (UINT)enc_param_size(n);
    return Ok;
}
static WINAPI GpStatus tt_GdipGetEncoderParameterList(GpImage *img, const GUID *clsid, UINT size, EncParams *out)
{
    if (!img || !clsid || !out) return InvalidParameter;
    const GUID *c = gp_encoder_container(*clsid);
    if (!c) return FileNotFound;
    UINT n = enc_param_count(*c);
    if (!n) return NotImplemented;
    if (size != enc_param_size(n) || !tt_mem_writable(out, size)) return InvalidParameter;
    if (!tt_poke_zero(out, size)) return InvalidParameter;
    if (!tt_poke_copy(&out->Count, &n, sizeof(n))) return InvalidParameter;
    EncParam last{ EncoderImageItems, 0, EncoderParameterValueTypePointer, nullptr };
    if (!tt_poke_copy(&out->Parameter[n - 1], &last, sizeof(last))) return InvalidParameter;
    if (n == 1) return Ok;
    ULONG *vals = (ULONG *)&out->Parameter[n];
    if (n == 2) {
        EncParam p0{ EncoderSaveFlag, 1, EncoderParameterValueTypeLong, vals };
        if (!tt_poke_copy(vals, gif_save_flags, sizeof gif_save_flags) ||
            !tt_poke_copy(&out->Parameter[0], &p0, sizeof(p0)))
            return InvalidParameter;
        return Ok;
    }
    if (n == 4) {
        EncParam ps[3] = {
            { EncoderCompression_, 5, EncoderParameterValueTypeLong, vals },
            { EncoderColorDepth_, 5, EncoderParameterValueTypeLong, vals + 5 },
            { EncoderSaveFlag, 2, EncoderParameterValueTypeLong, vals + 10 },
        };
        if (!tt_poke_copy(vals, tiff_compressions, sizeof tiff_compressions) ||
            !tt_poke_copy(vals + 5, tiff_color_depths, sizeof tiff_color_depths) ||
            !tt_poke_copy(vals + 10, tiff_save_flags, sizeof tiff_save_flags) ||
            !tt_poke_copy(&out->Parameter[0], ps, sizeof(ps)))
            return InvalidParameter;
        return Ok;
    }
    EncParam ps[4] = {
        { EncoderTransformation, 5, EncoderParameterValueTypeLong, vals },
        { EncoderQuality_, 1, EncoderParameterValueTypeLongRange, vals + 5 },
        { EncoderLuminanceTable, 0, EncoderParameterValueTypeShort, nullptr },
        { EncoderChrominanceTable, 0, EncoderParameterValueTypeShort, nullptr },
    };
    if (!tt_poke_copy(vals, jpeg_transforms, sizeof jpeg_transforms) ||
        !tt_poke_copy(vals + 5, jpeg_quality, sizeof jpeg_quality) ||
        !tt_poke_copy(&out->Parameter[0], ps, sizeof(ps)))
        return InvalidParameter;
    return Ok;
}

/* ================================================================== GDI DIBs and resources */
namespace {
struct BIH_ { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG xppm, yppm; DWORD biClrUsed, biClrImportant; };
struct BV4_ { BIH_ h; DWORD r, g, b, a; };
}
static WINAPI GpStatus tt_GdipCreateBitmapFromGdiDib(const BIH_ *info, void *bits, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    BIH_ bi;
    if (!info || !bits || !tt_peek_copy(&bi, info, sizeof bi)) return InvalidParameter;
    if (bi.biSize < sizeof(BIH_) || !tt_mem_readable(info, bi.biSize)) return InvalidParameter;
    if (bi.biWidth <= 0 || !bi.biHeight || bi.biHeight == INT_MIN) return InvalidParameter;
    UINT h = (UINT)(bi.biHeight < 0 ? -bi.biHeight : bi.biHeight);
    PixelFormat fmt;
    switch (bi.biBitCount) {
    case 1: fmt = PF_1bppIndexed; break;
    case 4: fmt = PF_4bppIndexed; break;
    case 8: fmt = PF_8bppIndexed; break;
    case 16:
        if (bi.biCompression == 0) fmt = PF_16bppRGB555;
        else if (bi.biCompression == 3 /* BI_BITFIELDS */) {
            const BYTE *mp = bi.biSize >= sizeof(BV4_)
                ? (const BYTE *)info + offsetof(BV4_, r)
                : (const BYTE *)info + sizeof(BIH_);
            DWORD m[3];
            if (!tt_peek_copy(m, mp, sizeof m)) return InvalidParameter;
            if (m[0] == 0x7c00 && m[1] == 0x3e0 && m[2] == 0x1f) fmt = PF_16bppRGB555;
            else if (m[0] == 0xf800 && m[1] == 0x7e0 && m[2] == 0x1f) fmt = PF_16bppRGB565;
            else return InvalidParameter;
        } else return InvalidParameter;
        break;
    case 24: fmt = PF_24bppRGB; break;
    case 32: fmt = PF_32bppRGB; break;
    default: return InvalidParameter;
    }
    if (bi.biCompression != 0 && !(bi.biCompression == 3 && bi.biBitCount == 16)) return InvalidParameter;
    uint64_t stride = 0, total = 0;
    if (!tt_dib_size((uint64_t)bi.biWidth, h, bi.biBitCount, &stride, &total, 0x7fffffffULL) ||
        !tt_mem_readable(bits, (size_t)total)) return InvalidParameter;
    UINT pal_n = 0;
    BYTE pal_raw[256 * 4];
    if (bi.biBitCount <= 8) {
        UINT max_n = 1u << bi.biBitCount;
        pal_n = bi.biClrUsed ? std::min(bi.biClrUsed, max_n) : max_n;
        const BYTE *q = (const BYTE *)info + bi.biSize;
        if (!tt_mem_readable(q, (size_t)pal_n * 4u) || !tt_peek_copy(pal_raw, q, (size_t)pal_n * 4u))
            return InvalidParameter;
    }
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)bi.biWidth, h, fmt, &b);
    if (st != Ok) return st;
    const BYTE *src = (const BYTE *)bits;
    size_t row_bytes = std::min((size_t)stride, (size_t)b->stride);
    for (UINT y = 0; y < h; y++) {
        UINT sy = bi.biHeight > 0 ? (h - 1u - y) : y;
        if (!tt_peek_copy(b->bits + (size_t)y * (size_t)b->stride, src + (size_t)sy * (size_t)stride, row_bytes)) {
            gp_bitmap_destroy(b);
            return InvalidParameter;
        }
    }
    if (pal_n) {
        b->pal.resize(pal_n);
        for (UINT i = 0; i < pal_n; i++)
            b->pal[i] = 0xff000000u | (DWORD)pal_raw[4 * i + 2] << 16 | (DWORD)pal_raw[4 * i + 1] << 8 | pal_raw[4 * i];
        b->palflags = 0;
    }
    if (!tt_poke_copy(out, &b, sizeof(b))) {
        gp_bitmap_destroy(b);
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromResource(HANDLE inst, const WCHAR *name, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpBitmap *nil = nullptr;
    if (!out || !tt_probe_poke_copy(out, &nil, sizeof nil)) return InvalidParameter;
    if (!name) return InvalidParameter;
    auto load = (HANDLE (WINAPI *)(HANDLE, const WCHAR *, UINT, int, int, UINT))GP_API("user32", "LoadImageW");
    auto del = (BOOL (WINAPI *)(HANDLE))GP_API("gdi32", "DeleteObject");
    HANDLE hbm = load ? load(inst, name, 0 /* IMAGE_BITMAP */, 0, 0, 0x2000 /* LR_CREATEDIBSECTION */) : nullptr;
    if (!hbm) return InvalidParameter;
    GpStatus st = reinterpret_cast<GpStatus (WINAPI *)(HANDLE, HANDLE, GpBitmap **)>(GP_API("gdiplus", "GdipCreateBitmapFromHBITMAP"))(hbm, nullptr, out);
    del(hbm);
    return st;
}
/* IDirectDrawSurface7: the bitmap copies the surface through Lock/Unlock (an app's object: not in an anonymous
 * namespace, CLAUDE.md gotchas) */
struct GpDDPF_ { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; };
struct GpDDSD2_ {
    DWORD dwSize, dwFlags, dwHeight, dwWidth; LONG lPitch; DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth,
    dwReserved; void *lpSurface; DWORD ckDestOverlay[2], ckDestBlt[2], ckSrcOverlay[2], ckSrcBlt[2]; GpDDPF_ ddpf;
    DWORD caps[4]; DWORD dwTextureStage;
};
struct GpIDDS7_ : tt::IUnknown {
    virtual HRESULT WINAPI AddAttachedSurface(void *) = 0; virtual HRESULT WINAPI AddOverlayDirtyRect(void *) = 0;
    virtual HRESULT WINAPI Blt(void *, void *, void *, DWORD, void *) = 0; virtual HRESULT WINAPI BltBatch(void *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI BltFast(DWORD, DWORD, void *, void *, DWORD) = 0; virtual HRESULT WINAPI DeleteAttachedSurface(DWORD, void *) = 0;
    virtual HRESULT WINAPI EnumAttachedSurfaces(void *, void *) = 0; virtual HRESULT WINAPI EnumOverlayZOrders(DWORD, void *, void *) = 0;
    virtual HRESULT WINAPI Flip(void *, DWORD) = 0; virtual HRESULT WINAPI GetAttachedSurface(void *, void **) = 0;
    virtual HRESULT WINAPI GetBltStatus(DWORD) = 0; virtual HRESULT WINAPI GetCaps(void *) = 0;
    virtual HRESULT WINAPI GetClipper(void **) = 0; virtual HRESULT WINAPI GetColorKey(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetDC(HDC *) = 0; virtual HRESULT WINAPI GetFlipStatus(DWORD) = 0;
    virtual HRESULT WINAPI GetOverlayPosition(LONG *, LONG *) = 0; virtual HRESULT WINAPI GetPalette(void **) = 0;
    virtual HRESULT WINAPI GetPixelFormat(GpDDPF_ *) = 0; virtual HRESULT WINAPI GetSurfaceDesc(GpDDSD2_ *) = 0;
    virtual HRESULT WINAPI Initialize(void *, GpDDSD2_ *) = 0; virtual HRESULT WINAPI IsLost() = 0;
    virtual HRESULT WINAPI Lock(void *, GpDDSD2_ *, DWORD, HANDLE) = 0; virtual HRESULT WINAPI ReleaseDC(HDC) = 0;
    virtual HRESULT WINAPI Restore() = 0; virtual HRESULT WINAPI SetClipper(void *) = 0;
    virtual HRESULT WINAPI SetColorKey(DWORD, void *) = 0; virtual HRESULT WINAPI SetOverlayPosition(LONG, LONG) = 0;
    virtual HRESULT WINAPI SetPalette(void *) = 0; virtual HRESULT WINAPI Unlock(void *) = 0;
};
TT_GUID(IID_IDirectDrawSurface7_, 0x06675a80, 0x3b9b, 0x11d2, 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b);
static WINAPI GpStatus tt_GdipCreateBitmapFromDirectDrawSurface(tt::IUnknown *surf, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!tt_probe_com_iface(surf, 3, true)) return InvalidParameter;
    tt::CallRefs refs;
    GpIDDS7_ *s = nullptr;
    HRESULT hr;
    GUID iid_dds7 = IID_IDirectDrawSurface7_;
    asm volatile("" : "+m"(iid_dds7));
    { tt::AppCall app; hr = surf->QueryInterface(iid_dds7, (void **)&s); }
    if (hr != S_OK || !s) return InvalidParameter;
    if (!tt_probe_com_slots(s, { 25, 32 }, true)) {
        if (tt_probe_com_iface(s, 3, true)) { tt::AppCall app; s->Release(); }
        return InvalidParameter;
    }
    refs.hold(s, [](void *p) { if (p && !tt_unwind_ending) { tt::AppCall app; ((GpIDDS7_ *)p)->Release(); } });
    GpDDSD2_ d{};
    d.dwSize = sizeof d;
    GpStatus st = InvalidParameter;
    { tt::AppCall app; hr = s->Lock(nullptr, &d, 1 /* DDLOCK_WAIT */ | 0x800 /* DDLOCK_READONLY */, nullptr); }
    if (hr == S_OK) {
        refs.hold(s, [](void *p) { if (p && !tt_unwind_ending) { tt::AppCall app; ((GpIDDS7_ *)p)->Unlock(nullptr); } });
        GpBitmap *b = nullptr;
        const GpDDPF_ &p = d.ddpf;
        PixelFormat fmt = 0;
        if (p.dwFlags & 0x40 /* DDPF_RGB */) {
            bool alpha = (p.dwFlags & 1 /* DDPF_ALPHAPIXELS */) && p.dwRGBAlphaBitMask;
            if (p.dwRGBBitCount == 32 && p.dwRBitMask == 0xff0000 && p.dwBBitMask == 0xff) fmt = alpha ? PF_32bppARGB : PF_32bppRGB;
            else if (p.dwRGBBitCount == 24 && p.dwRBitMask == 0xff0000) fmt = PF_24bppRGB;
            else if (p.dwRGBBitCount == 16 && p.dwRBitMask == 0xf800) fmt = PF_16bppRGB565;
            else if (p.dwRGBBitCount == 16 && p.dwRBitMask == 0x7c00) fmt = alpha ? PF_16bppARGB1555 : PF_16bppRGB555;
        }
        if (fmt && d.dwWidth && d.dwHeight && d.dwWidth <= 0x7fffffff && d.dwHeight <= 0x7fffffff && d.lpSurface) {
            uint64_t row64 = ((uint64_t)p.dwRGBBitCount * d.dwWidth + 7u) / 8u;
            uint64_t ap = d.lPitch >= 0 ? (uint64_t)(uint32_t)d.lPitch : (uint64_t)(-(int64_t)d.lPitch);
            uint64_t rows_m1 = (uint64_t)d.dwHeight - 1u, off = 0, span = 0;
            uintptr_t base = (uintptr_t)d.lpSurface, lo = 0;
            bool span_ok = row64 <= SIZE_MAX && (d.dwHeight == 1 || ap >= row64) &&
                           tt::checked_mul(rows_m1, ap, &off) &&
                           !__builtin_add_overflow(off, row64, &span) && span <= SIZE_MAX;
            if (span_ok) {
                if (d.lPitch >= 0) {
                    span_ok = (uint64_t)base <= (uint64_t)UINTPTR_MAX - span;
                    lo = base;
                } else {
                    span_ok = off <= (uint64_t)base && (uint64_t)base <= (uint64_t)UINTPTR_MAX - row64;
                    lo = base - (uintptr_t)off;
                }
            }
            if (span_ok && tt_mem_readable((const void *)lo, (size_t)span)) {
                st = gp_bitmap_new(d.dwWidth, d.dwHeight, fmt, &b);
                if (st == Ok) {
                    refs.hold(b, [](void *q) { gp_bitmap_destroy((GpBitmap *)q); });
                    size_t row = wic_row_bytes(b->pf->bpp, b->w);
                    bool ok = true;
                    for (UINT y = 0; y < b->h; y++) {
                        uintptr_t step = (uintptr_t)y * (uintptr_t)ap;
                        const void *src_row = (const void *)(d.lPitch >= 0 ? (base + step) : (base - step));
                        if (!tt_peek_copy(b->bits + (size_t)y * b->stride, src_row, row)) { ok = false; break; }
                    }
                    if (!ok) { refs.undo(b); b = nullptr; st = InvalidParameter; }
                }
            }
        }
        refs.undo(s);   /* Unlock */
        if (b) {
            if (tt_mem_writable(out, sizeof(b)) && tt_poke(out, b)) refs.give(b);
            else { refs.undo(b); st = InvalidParameter; }
        }
    }
    return st;
}

/* ================================================================== cached bitmaps */
struct GpCachedBitmap { GpBitmap *b; };
static WINAPI GpStatus tt_GdipCreateCachedBitmap(GpBitmap *src, GpGraphics *g, GpCachedBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpCachedBitmap *z = nullptr;
    if (!tt_poke(out, z)) return InvalidParameter;
    if (!src || !g) return InvalidParameter;
    if (src->type != ImageTypeBitmap) return InvalidParameter;
    /* the device format: premultiplied BGRA, drawn without conversion */
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new(src->w, src->h, PF_32bppPARGB, &b);
    if (st != Ok) return st;
    st = gp_bitmap_read(src, GpRect{ 0, 0, (INT)src->w, (INT)src->h }, b->pf, b->bits, b->stride);
    if (st != Ok) { gp_bitmap_destroy(b); return st; }
    b->dpix = g->dpix; b->dpiy = g->dpiy;   /* drawn 1:1 in device pixels */
    GpCachedBitmap *cb = new (std::nothrow) GpCachedBitmap{ b };
    if (!cb) { gp_bitmap_destroy(b); return OutOfMemory; }
    gp_obj_reg(cb, GP_KIND_CACHEDBMP);
    if (!tt_poke(out, cb)) { gp_obj_unreg(cb, GP_KIND_CACHEDBMP); gp_bitmap_destroy(b); delete cb; return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipDeleteCachedBitmap(GpCachedBitmap *c)
{
    if (!gp_obj_unreg(c, GP_KIND_CACHEDBMP)) return InvalidParameter;
    gp_bitmap_destroy(c->b);
    delete c;
    return Ok;
}
static WINAPI GpStatus tt_GdipDrawCachedBitmap(GpGraphics *g, GpCachedBitmap *c, INT x, INT y)
{
    if (!g || !gp_obj_valid(c, GP_KIND_CACHEDBMP)) return InvalidParameter;
    GP_LOCK(g);
    /* Windows: a cached bitmap ignores every transform but the translation */
    GpMatrix saved = g->st.world;
    INT unit = g->st.page_unit;
    REAL scale = g->st.page_scale;
    g->st.world = GpMatrix{};
    g->st.world.m[4] = saved.m[4]; g->st.world.m[5] = saved.m[5];
    g->st.page_unit = UnitPixel; g->st.page_scale = 1;
    GpStatus st = reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *, GpImage *, INT, INT, INT, INT, INT, INT, INT, INT, INT, void *, void *, void *)>
        (GP_API("gdiplus", "GdipDrawImageRectRectI"))(g, c->b, x, y, (INT)c->b->w, (INT)c->b->h, 0, 0, (INT)c->b->w, (INT)c->b->h, UnitPixel, nullptr, nullptr, nullptr);
    g->st.world = saved; g->st.page_unit = unit; g->st.page_scale = scale;
    return st;
}

/* ================================================================== palettes */
enum { PaletteTypeCustom, PaletteTypeOptimal, PaletteTypeFixedBW, PaletteTypeFixedHalftone8, PaletteTypeFixedHalftone27,
       PaletteTypeFixedHalftone64, PaletteTypeFixedHalftone125, PaletteTypeFixedHalftone216, PaletteTypeFixedHalftone252,
       PaletteTypeFixedHalftone256 };
static WINAPI HANDLE tt_GdipCreateHalftonePalette(void)
{
    /* the GDI halftone palette Windows uses for 8 bpp displays: the 6x6x6 cube with the 20 system colours */
    struct { WORD ver, n; DWORD e[256]; } lp{ 0x300, 256, {} };
    bool ok;
    std::vector<WICColor> c = wic_predefined_palette(WICBitmapPaletteTypeFixedHalftone256, false, &ok);
    for (UINT i = 0; i < 256 && i < c.size(); i++) lp.e[i] = (c[i] >> 16 & 0xff) | (c[i] & 0xff00) | (c[i] & 0xff) << 16;
    auto create = (HANDLE (WINAPI *)(const void *))GP_API("gdi32", "CreatePalette");
    return create ? create(&lp) : nullptr;
}
static WINAPI GpStatus tt_GdipInitializePalette(UINT *pal, INT type, INT desired, BOOL transparent, GpBitmap *b)
{
    if (!pal) return InvalidParameter;
    switch (type) {
    case PaletteTypeCustom: return Ok;
    case PaletteTypeOptimal: {
        uint32_t cap = 0;
        if (!b || !tt_mem_writable(pal, 2 * sizeof(UINT)) || !tt_peek_u32(pal + 1, &cap)) return InvalidParameter;
        if (desired < 0 || cap < (UINT)desired) return GenericError;
        if (b->locked) return WrongState;
        /* an optimal palette of desired colours from the bitmap (WIC's median cut) */
        uint64_t s64 = 0;   /* a 1 bpp bitmap's 24 bpp copy can outgrow an INT */
        size_t n;
        wic_buf px;   /* malloc: a failure is OutOfMemory, not std::terminate (review 261 M3) */
        if (!tt_dib_stride(b->w, 24u, &s64) || s64 > 0x7fffffff || !wic_alloc_size(s64, b->h, 1, &n) || !px.alloc(n)) return OutOfMemory;
        INT stride = (INT)s64;
        GpStatus st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, wic_pf_find(GUID_WICPixelFormat24bppBGR), px.p, stride);
        if (st != Ok) return st;
        IWICImagingFactory2_ *f = gp_factory();
        if (!f) return OutOfMemory;
        IWICBitmap_ *wb = nullptr;
        IWICPalette_ *p = nullptr;
        HRESULT hr = f->CreateBitmapFromMemory(b->w, b->h, &GUID_WICPixelFormat24bppBGR, (UINT)stride, (UINT)px.n, px.p, &wb);
        if (SUCCEEDED(hr)) hr = wic_create_palette(&p);
        if (SUCCEEDED(hr)) hr = p->InitializeFromBitmap((IWICBitmapSource_ *)wb, (UINT)desired, transparent);
        if (SUCCEEDED(hr)) {
            std::vector<WICColor> c = wic_palette_get(p);
            if (c.size() > cap) hr = E_FAIL;
            else if (!tt_probe_write_array(pal, 2 + c.size(), sizeof(UINT))) hr = E_INVALIDARG;
            else {
                UINT hdr[2] = { 0, (UINT)c.size() };
                if (!tt_poke_copy(pal, hdr, sizeof(hdr)) ||
                    (!c.empty() && !tt_poke_copy(pal + 2, c.data(), c.size() * 4)))
                    hr = E_INVALIDARG;
            }
        }
        if (p) p->Release();
        if (wb) wb->Release();
        return gp_status(hr);
    }
    case PaletteTypeFixedBW: case PaletteTypeFixedHalftone8: case PaletteTypeFixedHalftone27: case PaletteTypeFixedHalftone64:
    case PaletteTypeFixedHalftone125: case PaletteTypeFixedHalftone216: case PaletteTypeFixedHalftone252:
    case PaletteTypeFixedHalftone256: {
        uint32_t cap = 0;
        if (!tt_mem_writable(pal, 2 * sizeof(UINT)) || !tt_peek_u32(pal + 1, &cap)) return InvalidParameter;
        bool ok;
        std::vector<WICColor> c = wic_predefined_palette((DWORD)type, false, &ok);
        if (!ok) return OutOfMemory;
        size_t total = c.size() + (transparent ? 1 : 0);
        if (cap < total) return GenericError;
        if (!tt_probe_write_array(pal, 2 + total, sizeof(UINT))) return InvalidParameter;
        /* Windows (Wine's test_GdipInitializePalette): the palette type in the flags' second byte */
        UINT hdr[2] = { (UINT)type << 8, (UINT)total };
        UINT zero = 0;
        if (!tt_poke_copy(pal, hdr, sizeof(hdr)) ||
            (!c.empty() && !tt_poke_copy(pal + 2, c.data(), c.size() * 4)) ||
            (transparent && !tt_poke_copy(pal + 2 + c.size(), &zero, sizeof(zero))))
            return InvalidParameter;
        return Ok;
    }
    }
    return InvalidParameter;
}

/* ================================================================== histograms */
enum { HistogramFormatARGB, HistogramFormatPARGB, HistogramFormatRGB, HistogramFormatGray, HistogramFormatB,
       HistogramFormatG, HistogramFormatR, HistogramFormatA };
static WINAPI TT_NOSP GpStatus tt_GdipBitmapGetHistogramSize(INT, UINT *n)
{
    if (!n) return InvalidParameter;
    UINT cnt = 256;
    return tt_probe_poke_copy(n, &cnt, sizeof cnt) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipBitmapGetHistogram(GpBitmap *b, INT format, UINT n, UINT *c0, UINT *c1, UINT *c2, UINT *c3)
{
    if (!b || n != 256) return InvalidParameter;
    UINT *ch[4] = { c0, c1, c2, c3 };
    int need;
    switch (format) {
    case HistogramFormatARGB: case HistogramFormatPARGB: need = 4; break;
    case HistogramFormatRGB: need = 3; break;
    case HistogramFormatGray: case HistogramFormatB: case HistogramFormatG: case HistogramFormatR: case HistogramFormatA: need = 1; break;
    default: return InvalidParameter;
    }
    /* exactly the channels of the format (a pointer more or less is InvalidParameter) */
    for (int i = 0; i < 4; i++) if ((i < need) != (ch[i] != nullptr)) return InvalidParameter;
    if (b->locked) return WrongState;
    for (int i = 0; i < need; i++) if (!tt_mem_writable(ch[i], 256 * sizeof(UINT))) return InvalidParameter;
    wic_buf row;   /* malloc + INT stride cap: a wide 1 bpp bitmap's 32 bpp row is OutOfMemory, not a wrapped size */
    if (b->w > 0x1fffffff || !row.alloc((size_t)b->w * 4)) return OutOfMemory;
    UINT hist[4][256] = {};
    const wic_pf *pf = wic_pf_find(format == HistogramFormatPARGB ? GUID_WICPixelFormat32bppPBGRA : GUID_WICPixelFormat32bppBGRA);
    for (UINT y = 0; y < b->h; y++) {
        GpStatus st = gp_bitmap_read(b, GpRect{ 0, (INT)y, (INT)b->w, 1 }, pf, row.p, (INT)row.n);
        if (st != Ok) return st;
        for (UINT x = 0; x < b->w; x++) {
            const BYTE *p = &row.p[(size_t)x * 4];   /* B G R A */
            switch (format) {
            case HistogramFormatARGB: case HistogramFormatPARGB: hist[0][p[3]]++; hist[1][p[2]]++; hist[2][p[1]]++; hist[3][p[0]]++; break;
            case HistogramFormatRGB: hist[0][p[2]]++; hist[1][p[1]]++; hist[2][p[0]]++; break;
            case HistogramFormatGray: hist[0][(76 * p[2] + 150 * p[1] + 30 * p[0]) / 256]++; break;
            case HistogramFormatB: hist[0][p[0]]++; break;
            case HistogramFormatG: hist[0][p[1]]++; break;
            case HistogramFormatR: hist[0][p[2]]++; break;
            default: hist[0][p[3]]++; break;
            }
        }
    }
    for (int i = 0; i < need; i++) if (!tt_poke_copy(ch[i], hist[i], sizeof(hist[i]))) return InvalidParameter;
    return Ok;
}

/* ================================================================== format conversion */
enum { DitherTypeNone, DitherTypeSolid, DitherTypeOrdered4x4, DitherTypeOrdered8x8, DitherTypeOrdered16x16,
       DitherTypeSpiral4x4, DitherTypeSpiral8x8, DitherTypeDualSpiral4x4, DitherTypeDualSpiral8x8, DitherTypeErrorDiffusion };
static WINAPI GpStatus tt_GdipBitmapConvertFormat(GpBitmap *b, PixelFormat fmt, INT dither, INT paltype, UINT *pal, REAL alpha_threshold)
{
    if (!b || dither < DitherTypeNone || dither > DitherTypeErrorDiffusion) return InvalidParameter;
    if (b->type != ImageTypeBitmap) return InvalidParameter;
    const wic_pf *dpf = gp_wic_format(fmt);
    if (!dpf) return fmt == PF_48bppRGB || fmt == PF_64bppARGB || fmt == PF_64bppPARGB || fmt == PF_16bppGrayScale ? NotImplemented : InvalidParameter;
    if (b->locked) return WrongState;
    if (__atomic_load_n(&b->busy, __ATOMIC_ACQUIRE)) return ObjectBusy;
    if (fmt == b->fmt) return Ok;
    bool indexed = (fmt & 0x10000) != 0;
    UINT palflags = 0, cnt = 0;
    ARGB pal_entries[256];
    if (indexed) {
        if (!pal || !tt_mem_readable(pal, 8)) return InvalidParameter;
        if (!tt_peek_copy(&palflags, pal, sizeof(palflags)) || !tt_peek_copy(&cnt, pal + 1, sizeof(cnt)))
            return InvalidParameter;
        UINT maxn = 1u << gp_bpp(fmt);
        if (!cnt || cnt > maxn || maxn > 256 || !tt_mem_readable(pal + 2, (size_t)cnt * sizeof(ARGB)) ||
            !tt_peek_copy(pal_entries, pal + 2, (size_t)cnt * sizeof(ARGB)))
            return InvalidParameter;
    }
    (void)paltype;
    GpBitmap *nb = nullptr;
    GpStatus st = gp_bitmap_new(b->w, b->h, fmt, &nb);
    if (st != Ok) return st;
    if (indexed) {
        nb->pal.assign(pal_entries, pal_entries + cnt);
        nb->palflags = palflags;
        /* pixels whose alpha is below the threshold (a percentage) map to the first transparent entry */
        INT tidx = -1;
        for (UINT i = 0; i < cnt; i++) if (!(nb->pal[i] >> 24)) { tidx = (INT)i; break; }
        wic_buf row, err;   /* malloc + INT stride cap: a wide 1 bpp bitmap's 32 bpp row is OutOfMemory, not a wrapped size */
        size_t en = 0;
        if (b->w > 0x1fffffff || !row.alloc((size_t)b->w * 4)) { gp_bitmap_destroy(nb); return OutOfMemory; }
        const wic_pf *bgra = wic_pf_find(GUID_WICPixelFormat32bppBGRA);
        UINT thr = !(alpha_threshold > 0) ? 0u : alpha_threshold >= 100 ? 255u : (UINT)(alpha_threshold * 255 / 100);
        bool diffuse = dither == DitherTypeErrorDiffusion;   /* err: the next row's error per channel */
        if (diffuse && (!wic_alloc_size(b->w + 2ull, 6, sizeof(int), &en) || !err.alloc(en))) { gp_bitmap_destroy(nb); return OutOfMemory; }
        static const BYTE bayer[4][4] = { { 0, 8, 2, 10 }, { 12, 4, 14, 6 }, { 3, 11, 1, 9 }, { 15, 7, 13, 5 } };
        for (UINT y = 0; y < b->h; y++) {
            st = gp_bitmap_read(b, GpRect{ 0, (INT)y, (INT)b->w, 1 }, bgra, row.p, (INT)row.n);
            if (st != Ok) { gp_bitmap_destroy(nb); return st; }
            BYTE *drow = nb->bits + (size_t)y * nb->stride;
            int *cur = diffuse ? (int *)err.p + (size_t)(y & 1) * (b->w + 2) * 3 : nullptr, *nxt = diffuse ? (int *)err.p + (size_t)((y + 1) & 1) * (b->w + 2) * 3 : nullptr;
            if (diffuse) memset(nxt, 0, ((size_t)b->w + 2) * 3 * sizeof(int));
            for (UINT x = 0; x < b->w; x++) {
                const BYTE *p = &row.p[(size_t)x * 4];
                UINT idx = 0;
                if (tidx >= 0 && p[3] < thr) idx = (UINT)tidx;
                else {
                    int c[3] = { p[2], p[1], p[0] };
                    if (diffuse) for (int k = 0; k < 3; k++) c[k] = std::clamp(c[k] + cur[(x + 1) * 3 + k] / 16, 0, 255);
                    else if (dither >= DitherTypeOrdered4x4) {
                        int o = (bayer[y & 3][x & 3] - 8) * 4;
                        for (int k = 0; k < 3; k++) c[k] = std::clamp(c[k] + o, 0, 255);
                    }
                    UINT best = UINT_MAX;
                    for (UINT i = 0; i < cnt; i++) {
                        ARGB e = nb->pal[i];
                        if ((INT)i == tidx) continue;
                        int dr = c[0] - (int)(e >> 16 & 0xff), dg = c[1] - (int)(e >> 8 & 0xff), db = c[2] - (int)(e & 0xff);
                        UINT dist = (UINT)(dr * dr + dg * dg + db * db);
                        if (dist < best) { best = dist; idx = i; }
                    }
                    if (diffuse) {
                        ARGB e = nb->pal[idx];
                        int q[3] = { c[0] - (int)(e >> 16 & 0xff), c[1] - (int)(e >> 8 & 0xff), c[2] - (int)(e & 0xff) };
                        for (int k = 0; k < 3; k++) {   /* Floyd-Steinberg */
                            cur[(x + 2) * 3 + k] += q[k] * 7;
                            nxt[x * 3 + k] += q[k] * 3; nxt[(x + 1) * 3 + k] += q[k] * 5; nxt[(x + 2) * 3 + k] += q[k];
                        }
                    }
                }
                put_px(drow, x, gp_bpp(fmt), idx);
            }
        }
    } else {
        st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, nb->pf, nb->bits, nb->stride);
        if (st != Ok) { gp_bitmap_destroy(nb); return st; }
    }
    /* the bitmap takes over the converted pixels (a caller's Scan0 is no longer referenced) */
    GpPxBuf *old_own = nullptr, *old_pbgra = nullptr;
    {
        tt::ScopedLock lk(b->pbgra_mu);
        old_own = b->own_buf; old_pbgra = b->pbgra_buf;
        b->pbgra_buf = nullptr;
        __atomic_store_n(&b->pbgra_valid, false, __ATOMIC_RELEASE);
        b->own_buf = nb->own_buf; b->bits = nb->bits; nb->own_buf = nullptr; nb->bits = nullptr;
        b->fmt = fmt; b->pf = nb->pf; b->stride = nb->stride; b->pal = nb->pal; b->palflags = nb->palflags;
        b->flags = (b->flags & ~2u) | ((fmt & 0x40000) ? 2u : 0u);
    }
    if (old_own) old_own->release();
    if (old_pbgra) old_pbgra->release();
    gp_bitmap_destroy(nb);
    return Ok;
}

/* ================================================================== effects */
namespace {
TT_GUID(BlurEffectGuid, 0x633c80a4, 0x1843, 0x482b, 0x9e, 0xf2, 0xbe, 0x28, 0x34, 0xc5, 0xfd, 0xd4);
TT_GUID(SharpenEffectGuid, 0x63cbf3ee, 0xc526, 0x402c, 0x8f, 0x71, 0x62, 0xc5, 0x40, 0xbf, 0x51, 0x42);
TT_GUID(ColorMatrixEffectGuid, 0x718f2615, 0x7933, 0x40e3, 0xa5, 0x11, 0x5f, 0x68, 0xfe, 0x14, 0xdd, 0x74);
TT_GUID(ColorLUTEffectGuid, 0xa7ce72a9, 0x0f7f, 0x40d7, 0xb3, 0xcc, 0xd0, 0xc0, 0x2d, 0x5c, 0x32, 0x12);
TT_GUID(BrightnessContrastEffectGuid, 0xd3a1dbe1, 0x8ec4, 0x4c17, 0x9f, 0x4c, 0xea, 0x97, 0xad, 0x1c, 0x34, 0x3d);
TT_GUID(HueSaturationLightnessEffectGuid, 0x8b2dd6c3, 0xeb07, 0x4d87, 0xa5, 0xf0, 0x71, 0x08, 0xe2, 0x6a, 0x9c, 0x5f);
TT_GUID(LevelsEffectGuid, 0x99c354ec, 0x2a31, 0x4f3a, 0x8c, 0x34, 0x17, 0xa8, 0x03, 0xb3, 0x3a, 0x25);
TT_GUID(TintEffectGuid, 0x1077af00, 0x2848, 0x4441, 0x94, 0x89, 0x44, 0xad, 0x4c, 0x2d, 0x7a, 0x2c);
TT_GUID(ColorBalanceEffectGuid, 0x537e597d, 0x251e, 0x48da, 0x96, 0x64, 0x29, 0xca, 0x49, 0x6b, 0x70, 0xf8);
TT_GUID(RedEyeCorrectionEffectGuid, 0x74d29d05, 0x69a4, 0x4266, 0x95, 0x49, 0x3c, 0xc5, 0x28, 0x36, 0xb6, 0x32);
TT_GUID(ColorCurveEffectGuid, 0xdd6a0022, 0x58e4, 0x4a67, 0x9d, 0x9b, 0xd4, 0x8e, 0xb8, 0x81, 0xa5, 0x3d);
enum EffectType { EfBlur, EfSharpen, EfTint, EfRedEye, EfColorMatrix, EfColorLUT, EfBrightnessContrast, EfHSL,
                  EfColorBalance, EfLevels, EfColorCurve };
struct Effect {
    EffectType type;
    BYTE params[1024];
    bool set = false;
    /* red-eye: a copy of the program's RECTs, taken at SetEffectParameters (review 261 L2: the program may free its
     * array before the effect is applied) */
    INT *areas = nullptr;
    UINT nareas = 0;
    Effect() = default;
    Effect(const Effect &) = delete;
    Effect &operator=(const Effect &) = delete;
    ~Effect() { free(areas); }
};
const struct { const GUID *g; EffectType t; UINT size; } effects[] = {
    { &BlurEffectGuid, EfBlur, 8 }, { &SharpenEffectGuid, EfSharpen, 8 }, { &TintEffectGuid, EfTint, 8 },
    { &RedEyeCorrectionEffectGuid, EfRedEye, (UINT)(sizeof(void *) == 8 ? 16 : 8) }, { &ColorMatrixEffectGuid, EfColorMatrix, 100 },
    { &ColorLUTEffectGuid, EfColorLUT, 1024 }, { &BrightnessContrastEffectGuid, EfBrightnessContrast, 8 },
    { &HueSaturationLightnessEffectGuid, EfHSL, 12 }, { &ColorBalanceEffectGuid, EfColorBalance, 12 },
    { &LevelsEffectGuid, EfLevels, 12 }, { &ColorCurveEffectGuid, EfColorCurve, 12 },
};
UINT effect_size(EffectType t) { for (auto &e : effects) if (e.t == t) return e.size; return 0; }

inline BYTE clamp8(float v) { return !(v > 0) ? (BYTE)0 : v >= 255 ? (BYTE)255 : (BYTE)(int)(v + 0.5f); }
void rgb_to_hsl(float r, float g, float b, float &h, float &s, float &l)
{
    float mx = std::max({ r, g, b }), mn = std::min({ r, g, b });
    l = (mx + mn) / 2;
    if (mx == mn) { h = s = 0; return; }
    float d = mx - mn;
    s = l > 0.5f ? d / (2 - mx - mn) : d / (mx + mn);
    if (mx == r) h = (g - b) / d + (g < b ? 6 : 0);
    else if (mx == g) h = (b - r) / d + 2;
    else h = (r - g) / d + 4;
    h /= 6;
}
float hue2rgb(float p, float q, float t)
{
    if (t < 0) t += 1;
    if (t > 1) t -= 1;
    if (t < 1.f / 6) return p + (q - p) * 6 * t;
    if (t < 0.5f) return q;
    if (t < 2.f / 3) return p + (q - p) * (2.f / 3 - t) * 6;
    return p;
}
void hsl_to_rgb(float h, float s, float l, float &r, float &g, float &b)
{
    if (s == 0) { r = g = b = l; return; }
    float q = l < 0.5f ? l * (1 + s) : l + s - l * s, p = 2 * l - q;
    r = hue2rgb(p, q, h + 1.f / 3); g = hue2rgb(p, q, h); b = hue2rgb(p, q, h - 1.f / 3);
}

/* the per-channel tables of the colour effects (index: B G R A); false: not a per-pixel table effect */
bool effect_luts(const Effect *e, BYTE lut[4][256])
{
    for (int c = 0; c < 4; c++) for (int i = 0; i < 256; i++) lut[c][i] = (BYTE)i;
    const INT *ip = (const INT *)e->params;
    switch (e->type) {
    case EfColorLUT:
        /* ColorLUTParams: lutB, lutG, lutR, lutA */
        memcpy(lut, e->params, 1024);
        return true;
    case EfBrightnessContrast: {
        INT br = std::clamp(ip[0], -255, 255), ct = std::clamp(ip[1], -100, 100);
        float k = ct >= 0 ? 1 + ct / 100.f * 3 : 1 + ct / 100.f;
        for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) lut[c][i] = clamp8((i + br - 127.5f) * k + 127.5f);
        return true;
    }
    case EfLevels: {
        /* highlight 0..100, midtone -100..100, shadow 0..100 (percent of the range) */
        INT hi = std::clamp(ip[0], 0, 100), mid = std::clamp(ip[1], -100, 100), sh = std::clamp(ip[2], 0, 100);
        float w = 255 * hi / 100.f, bl = 255 * sh / 100.f;
        if (w <= bl) w = bl + 1;
        float gamma = mid >= 0 ? 1 + mid / 100.f : 1 / (1 - mid / 100.f);
        for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) {
            float v = std::clamp((i - bl) / (w - bl), 0.f, 1.f);
            lut[c][i] = clamp8(powf(v, 1 / gamma) * 255);
        }
        return true;
    }
    case EfColorBalance: {
        /* cyanRed, magentaGreen, yellowBlue: -100..100 shift the channel */
        INT cr = std::clamp(ip[0], -100, 100), mg = std::clamp(ip[1], -100, 100), yb = std::clamp(ip[2], -100, 100);
        for (int i = 0; i < 256; i++) {
            lut[2][i] = clamp8(i + cr * 2.55f); lut[1][i] = clamp8(i + mg * 2.55f); lut[0][i] = clamp8(i + yb * 2.55f);
        }
        return true;
    }
    case EfColorCurve: {
        /* CurveAdjustments: Exposure, Density, Contrast, Highlight, Shadow, Midtone, WhiteSaturation, BlackSaturation;
         * CurveChannel: All, Red, Green, Blue */
        INT adj = ip[0], ch = ip[1], v = ip[2];
        BYTE t[256];
        for (int i = 0; i < 256; i++) {
            float x = i / 255.f, y = x;
            switch (adj) {
            case 0: y = x * powf(2, std::clamp(v, -255, 255) / 100.f); break;
            case 1: y = x * powf(2, -std::clamp(v, -255, 255) / 100.f); break;
            case 2: { float k = 1 + std::clamp(v, -100, 100) / 100.f; y = (x - 0.5f) * k + 0.5f; break; }
            case 3: y = x + std::clamp(v, -100, 100) / 100.f * x * x; break;
            case 4: y = x + std::clamp(v, -100, 100) / 100.f * (1 - x) * (1 - x); break;
            case 5: { float gm = 1 + std::clamp(v, -100, 100) / 100.f; y = powf(x, 1 / std::max(gm, 0.01f)); break; }
            case 6: { float wv = std::clamp(v, 0, 255) / 255.f; y = wv > 0 ? x / wv : 1; break; }
            case 7: { float bv = std::clamp(v, 0, 255) / 255.f; y = bv < 1 ? (x - bv) / (1 - bv) : 0; break; }
            }
            t[i] = clamp8(y * 255);
        }
        for (int c = 0; c < 3; c++) {
            bool on = ch == 0 || (ch == 1 && c == 2) || (ch == 2 && c == 1) || (ch == 3 && c == 0);
            if (on) memcpy(lut[c], t, 256);
        }
        return true;
    }
    default: return false;
    }
}

/* applies e to the PARGB-free straight BGRA pixels px (w x h) inside rc */
GpStatus apply_effect(const Effect *e, BYTE *px, UINT w, UINT h, const GpRect &rc)
{
    BYTE lut[4][256];
    auto each = [&](auto f) {
        for (INT y = rc.Y; y < rc.Y + rc.Height; y++) for (INT x = rc.X; x < rc.X + rc.Width; x++) f(px + ((size_t)y * w + x) * 4);
    };
    if (effect_luts(e, lut)) { each([&](BYTE *p) { for (int c = 0; c < 4; c++) p[c] = lut[c][p[c]]; }); return Ok; }
    const INT *ip = (const INT *)e->params;
    switch (e->type) {
    case EfColorMatrix: {
        const float (*m)[5] = (const float (*)[5])e->params;
        each([&](BYTE *p) {
            float in[4] = { p[2] / 255.f, p[1] / 255.f, p[0] / 255.f, p[3] / 255.f }, o[4];
            for (int j = 0; j < 4; j++) o[j] = in[0] * m[0][j] + in[1] * m[1][j] + in[2] * m[2][j] + in[3] * m[3][j] + m[4][j];
            p[2] = clamp8(o[0] * 255); p[1] = clamp8(o[1] * 255); p[0] = clamp8(o[2] * 255); p[3] = clamp8(o[3] * 255);
        });
        return Ok;
    }
    case EfHSL: {
        INT hue = std::clamp(ip[0], -180, 180), sat = std::clamp(ip[1], -100, 100), li = std::clamp(ip[2], -100, 100);
        each([&](BYTE *p) {
            float hh, s, l, r, g, b;
            rgb_to_hsl(p[2] / 255.f, p[1] / 255.f, p[0] / 255.f, hh, s, l);
            hh += hue / 360.f; if (hh < 0) hh += 1; if (hh >= 1) hh -= 1;
            s = std::clamp(s * (1 + sat / 100.f), 0.f, 1.f);
            l = li >= 0 ? l + (1 - l) * li / 100.f : l * (1 + li / 100.f);
            hsl_to_rgb(hh, s, l, r, g, b);
            p[2] = clamp8(r * 255); p[1] = clamp8(g * 255); p[0] = clamp8(b * 255);
        });
        return Ok;
    }
    case EfTint: {
        INT hue = std::clamp(ip[0], -180, 180), amount = std::clamp(ip[1], -100, 100);
        float tr, tg, tb;
        hsl_to_rgb((hue < 0 ? hue + 360 : hue) / 360.f, 1, 0.5f, tr, tg, tb);
        float k = amount / 100.f;
        each([&](BYTE *p) {
            float lum = (0.299f * p[2] + 0.587f * p[1] + 0.114f * p[0]) / 255.f;
            float c[3] = { tb, tg, tr };
            for (int j = 0; j < 3; j++) p[j] = clamp8(p[j] + (c[j] * lum * 255 - p[j]) * k);
        });
        return Ok;
    }
    case EfRedEye: {
        const INT *areas = e->areas;
        for (UINT i = 0; i < e->nareas; i++) {
            INT l = std::max(areas[4 * i], rc.X), t = std::max(areas[4 * i + 1], rc.Y);
            INT r = std::min(areas[4 * i + 2], rc.X + rc.Width), bt = std::min(areas[4 * i + 3], rc.Y + rc.Height);
            for (INT y = t; y < bt; y++) for (INT x = l; x < r; x++) {
                BYTE *p = px + ((size_t)y * w + x) * 4;
                if (p[2] > 1.5f * std::max(p[1], p[0])) p[2] = (BYTE)((p[1] + p[0]) / 2);
            }
        }
        return Ok;
    }
    case EfBlur: case EfSharpen: {
        float radius = *(const float *)e->params;
        if (!(radius >= 0) || radius > 255) return InvalidParameter;
        float amount = e->type == EfSharpen ? *(const float *)(e->params + 4) : 0;
        bool expand = e->type == EfBlur && *(const BOOL *)(e->params + 4);
        (void)expand;
        INT r = (INT)ceilf(radius);
        if (!r || rc.Width <= 0 || rc.Height <= 0) return Ok;
        /* a separable Gaussian (sigma = radius / 3) over the rectangle, edges clamped */
        float sigma = std::max(radius / 3, 0.5f);
        const INT klen = 2 * r + 1;
        std::vector<float> k((size_t)klen);
        float sum = 0;
        for (INT i = -r; i <= r; i++) sum += k[i + r] = expf(-(float)(i * i) / (2 * sigma * sigma));
        for (float &v : k) v /= sum;
        const float *kp = k.data();
        const INT rw = rc.Width, rh = rc.Height;
        /* malloc: a failure is OutOfMemory, not std::terminate (review 261 M3); the vertical pass writes px directly,
         * each pixel once, after reading only its own original value */
        size_t tn;
        if (__builtin_mul_overflow((size_t)rw * 4, (size_t)rh * sizeof(float), &tn)) return OutOfMemory;
        float *tmp = (float *)malloc(tn);
        if (!tmp) return OutOfMemory;
        /* Horizontal pass: accumulate all 4 channels in one tap sweep, split unclamped interior from borders */
        const INT x_mid_lo = std::min(r, rw);
        const INT x_mid_hi = std::max(x_mid_lo, rw - r);
        for (INT y = 0; y < rh; y++) {
            const BYTE *srow = px + ((size_t)(rc.Y + y) * w + rc.X) * 4;
            float *trow = tmp + (size_t)y * rw * 4;
            auto h_border = [&](INT x0, INT x1) {
                for (INT x = x0; x < x1; x++) {
                    float a0 = 0, a1 = 0, a2 = 0, a3 = 0;
                    for (INT i = -r; i <= r; i++) {
                        INT sx = std::clamp(x + i, 0, rw - 1);
                        const BYTE *sp = srow + (size_t)sx * 4;
                        float kv = kp[i + r];
                        a0 += kv * sp[0]; a1 += kv * sp[1]; a2 += kv * sp[2]; a3 += kv * sp[3];
                    }
                    float *dst = trow + (size_t)x * 4;
                    dst[0] = a0; dst[1] = a1; dst[2] = a2; dst[3] = a3;
                }
            };
            h_border(0, x_mid_lo);
            for (INT x = x_mid_lo; x < x_mid_hi; x++) {
                float a0 = 0, a1 = 0, a2 = 0, a3 = 0;
                const BYTE *sp = srow + (size_t)(x - r) * 4;
                for (INT t = 0; t < klen; t++, sp += 4) {
                    float kv = kp[t];
                    a0 += kv * sp[0]; a1 += kv * sp[1]; a2 += kv * sp[2]; a3 += kv * sp[3];
                }
                float *dst = trow + (size_t)x * 4;
                dst[0] = a0; dst[1] = a1; dst[2] = a2; dst[3] = a3;
            }
            h_border(x_mid_hi, rw);
        }
        /* Vertical pass: L1-tiled row-major y -> tile -> tap -> x*4 streaming (bit-exact tap order, SSE2 friendly) */
        constexpr INT V_TILE = 128;
        alignas(16) float acc[V_TILE * 4];
        const bool is_blur = (e->type == EfBlur);
        const float sharp_k = amount / 100.f;
        for (INT y = 0; y < rh; y++) {
            const bool y_inner = (y >= r && y < rh - r);
            BYTE *drow_base = px + ((size_t)(rc.Y + y) * w + rc.X) * 4;
            for (INT x0 = 0; x0 < rw; x0 += V_TILE) {
                const INT chunk = std::min(V_TILE, rw - x0);
                const size_t nf = (size_t)chunk * 4;
                memset(acc, 0, nf * sizeof(float));
                if (y_inner) {
                    for (INT i = -r; i <= r; i++) {
                        const float kv = kp[i + r];
                        const float *sr = tmp + ((size_t)(y + i) * rw + x0) * 4;
                        for (size_t j = 0; j < nf; j++) acc[j] += kv * sr[j];
                    }
                } else {
                    for (INT i = -r; i <= r; i++) {
                        const INT sy = std::clamp(y + i, 0, rh - 1);
                        const float kv = kp[i + r];
                        const float *sr = tmp + ((size_t)sy * rw + x0) * 4;
                        for (size_t j = 0; j < nf; j++) acc[j] += kv * sr[j];
                    }
                }
                BYTE *drow = drow_base + (size_t)x0 * 4;
                if (is_blur) {
                    for (size_t j = 0; j < nf; j++) drow[j] = clamp8(acc[j]);
                } else {
                    for (INT x = 0; x < chunk; x++) {
                        BYTE *d = drow + (size_t)x * 4;
                        const float *a = acc + (size_t)x * 4;
                        d[0] = clamp8(d[0] + (d[0] - a[0]) * sharp_k);
                        d[1] = clamp8(d[1] + (d[1] - a[1]) * sharp_k);
                        d[2] = clamp8(d[2] + (d[2] - a[2]) * sharp_k);
                    }
                }
            }
        }
        free(tmp);
        return Ok;
    }
    default: return NotImplemented;
    }
}
}
static WINAPI GpStatus tt_GdipCreateEffect(GUID guid, Effect **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    Effect *z = nullptr;
    if (!tt_poke(out, z)) return InvalidParameter;
    for (auto &e : effects) if (*e.g == guid) {
        Effect *ef = new (std::nothrow) Effect();
        if (!ef) return OutOfMemory;
        ef->type = e.t;
        memset(ef->params, 0, sizeof ef->params);
        gp_obj_reg(ef, GP_KIND_EFFECT);
        if (!tt_poke(out, ef)) { gp_obj_unreg(ef, GP_KIND_EFFECT); delete ef; return InvalidParameter; }
        return Ok;
    }
    return Win32Error;   /* Windows: an unknown effect GUID */
}
static WINAPI GpStatus tt_GdipDeleteEffect(Effect *e) { if (!gp_obj_unreg(e, GP_KIND_EFFECT)) return InvalidParameter; delete e; return Ok; }
static WINAPI GpStatus tt_GdipGetEffectParameterSize(Effect *e, UINT *size)
{
    if (!e || !size || !tt_mem_writable(size, sizeof(*size))) return InvalidParameter;
    UINT sz = effect_size(e->type);
    if (!tt_poke(size, sz)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetEffectParameters(Effect *e, UINT *size, void *params)
{
    if (!e || !size || !params || !tt_mem_writable(size, sizeof(*size))) return InvalidParameter;
    UINT n = effect_size(e->type);
    UINT cap = 0;
    if (!tt_peek_u32(size, &cap)) return InvalidParameter;
    if (cap < n || !tt_mem_writable(params, n)) return InvalidParameter;
    if (!tt_poke(size, n) || !tt_poke_copy(params, e->params, n)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetEffectParameters(Effect *e, const void *params, UINT size)
{
    if (!e || !params) return InvalidParameter;
    if (size != effect_size(e->type) || size > sizeof(e->params)) return InvalidParameter;
    BYTE pcopy[sizeof(e->params)];
    if (!tt_peek_copy(pcopy, params, size)) return InvalidParameter;
    if (e->type == EfRedEye) {   /* RedEyeCorrectionParams: numberOfAreas, then the RECT pointer (aligned) */
        UINT n = 0;
        const INT *a = nullptr;
        memcpy(&n, pcopy, sizeof(n));
        memcpy(&a, pcopy + sizeof(void *), sizeof(a));
        size_t bytes;
        INT *copy = nullptr;
        if (n && a) {
            if (!wic_alloc_size(n, 16, 1, &bytes)) return OutOfMemory;
            if (!tt_mem_readable(a, bytes)) return InvalidParameter;
            if (!(copy = (INT *)malloc(bytes))) return OutOfMemory;
            if (!tt_peek_copy(copy, a, bytes)) { free(copy); return InvalidParameter; }
        }
        free(e->areas);
        e->areas = copy;
        e->nareas = copy ? n : 0;
    }
    memcpy(e->params, pcopy, size);
    e->set = true;
    return Ok;
}
/* the bitmap's pixels (rc, NULL: all of it) through the effect, in place */
static WINAPI GpStatus tt_GdipBitmapApplyEffect(GpBitmap *b, Effect *e, const INT *roi, BOOL, void **aux, INT *auxsize)
{
    INT ri[4];
    if (!b || !e || (aux && !tt_mem_writable(aux, sizeof(*aux))) || (auxsize && !tt_mem_writable(auxsize, sizeof(*auxsize))) ||
        (roi && !tt_peek_copy(ri, roi, sizeof ri)) || (aux && !tt_poke(aux, (void *)nullptr)) || (auxsize && !tt_poke(auxsize, 0)))
        return InvalidParameter;
    if (b->locked) return WrongState;
    GpRect rc{ 0, 0, (INT)b->w, (INT)b->h };
    if (roi) {
        /* a RECT: left, top, right, bottom, clipped to the bitmap */
        INT l = std::max(ri[0], 0), t = std::max(ri[1], 0), r = std::min(ri[2], (INT)b->w), bt = std::min(ri[3], (INT)b->h);
        if (l >= r || t >= bt) return InvalidParameter;
        rc = GpRect{ l, t, r - l, bt - t };
    }
    size_t n;
    wic_buf px;   /* malloc: a failure is OutOfMemory, not std::terminate (review 261 M3) */
    if (b->w > 0x1fffffff || !wic_alloc_size(b->w, b->h, 4, &n) || !px.alloc(n)) return OutOfMemory;   /* INT stride */
    const wic_pf *bgra = wic_pf_find(GUID_WICPixelFormat32bppBGRA);
    GpStatus st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, bgra, px.p, (INT)b->w * 4);
    if (st == Ok) st = apply_effect(e, px.p, b->w, b->h, rc);
    if (st == Ok) st = gp_bitmap_write(b, rc, bgra, px.p + ((size_t)rc.Y * b->w + rc.X) * 4, (INT)b->w * 4);
    return st;
}
static WINAPI GpStatus tt_GdipBitmapCreateApplyEffect(GpBitmap **inputs, INT n, Effect *e, const INT *roi, INT *outrc, GpBitmap **out, BOOL aux_flag, void **aux, INT *auxsize)
{
    GpBitmap *src = nullptr;
    INT ri[4];
    if (!inputs || n != 1 || !tt_peek_copy(&src, inputs, sizeof src) || !src || !e || !out ||
        !tt_mem_writable(out, sizeof(*out)) || (outrc && !tt_mem_writable(outrc, 4 * sizeof(INT))) ||
        (aux && !tt_mem_writable(aux, sizeof(*aux))) || (auxsize && !tt_mem_writable(auxsize, sizeof(*auxsize))) ||
        (roi && !tt_peek_copy(ri, roi, sizeof ri))) return InvalidParameter;
    GpRect rc{ 0, 0, (INT)src->w, (INT)src->h };
    if (roi) {
        INT l = std::max(ri[0], 0), t = std::max(ri[1], 0), r = std::min(ri[2], (INT)src->w), bt = std::min(ri[3], (INT)src->h);
        if (l >= r || t >= bt) return InvalidParameter;
        rc = GpRect{ l, t, r - l, bt - t };
    }
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_clone_area(src, rc, &b);
    if (st != Ok) return st;
    st = tt_GdipBitmapApplyEffect(b, e, nullptr, aux_flag, aux, auxsize);
    if (st != Ok) { gp_bitmap_destroy(b); return st; }
    const INT orc[4] = { rc.X, rc.Y, rc.X + rc.Width, rc.Y + rc.Height };
    if ((outrc && !tt_poke_copy(outrc, orc, sizeof orc)) || !tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipDrawImageFX(GpGraphics *g, GpImage *img, GpRectF *src, GpMatrix *xform, Effect *e, void *attrs, INT unit)
{
    if (!gp_obj_valid(g, GP_KIND_GRAPHICS) || !gp_obj_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    if ((e && !gp_obj_valid(e, GP_KIND_EFFECT)) || (xform && !gp_obj_valid(xform, GP_KIND_MATRIX))) return InvalidParameter;
    if (src && !tt_mem_readable(src, sizeof(*src))) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    GpBitmap *b = (GpBitmap *)img;
    GpRectF r = src ? *src : GpRectF{ 0, 0, (REAL)b->w, (REAL)b->h };
    if (!isfinite(r.X) || !isfinite(r.Y) || !isfinite(r.Width) || !isfinite(r.Height)) return InvalidParameter;
    GP_LOCK(g);
    GpBitmap *tmp = nullptr;
    if (e) {
        GpBitmap *in[1] = { b };
        auto clamp_roi = [](double v) -> INT {
            if (!(v >= (double)INT_MIN)) return INT_MIN;
            if (v >= (double)INT_MAX) return INT_MAX;
            return (INT)v;
        };
        INT roi[4] = {
            clamp_roi(floor((double)r.X)),
            clamp_roi(floor((double)r.Y)),
            clamp_roi(ceil((double)r.X + (double)r.Width)),
            clamp_roi(ceil((double)r.Y + (double)r.Height))
        };
        INT outrc[4] = {};
        GpStatus st = tt_GdipBitmapCreateApplyEffect(in, 1, e, roi, outrc, &tmp, FALSE, nullptr, nullptr);
        if (st != Ok) return st;
        r.X -= (REAL)outrc[0]; r.Y -= (REAL)outrc[1];
    }
    GpMatrix saved = g->st.world;
    if (xform) g->st.world = mul(*xform, saved);
    GpStatus st = reinterpret_cast<GpStatus (WINAPI *)(GpGraphics *, GpImage *, REAL, REAL, REAL, REAL, REAL, REAL, REAL, REAL, INT, void *, void *, void *)>
        (GP_API("gdiplus", "GdipDrawImageRectRect"))(g, tmp ? tmp : b, 0, 0, r.Width, r.Height, r.X, r.Y, r.Width, r.Height, unit, attrs, nullptr, nullptr);
    g->st.world = saved;
    gp_bitmap_destroy(tmp);
    return st;
}

/* ================================================================== controls, image items, streams */
enum { TestControlForceBilinear, TestControlNoICM, TestControlGetBuildNumber };
static WINAPI GpStatus tt_GdipTestControl(INT control, void *param)
{
    switch (control) {
    case TestControlForceBilinear: case TestControlNoICM: return Ok;
    case TestControlGetBuildNumber:
        if (!param) return InvalidParameter;
        *(DWORD *)param = 3102;   /* Windows 10's gdiplus build */
        return Ok;
    }
    return InvalidParameter;
}
static WINAPI GpStatus tt_GdipImageForceValidation(GpImage *img) { return img ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipImageSetAbort(GpImage *img, void *) { return img ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGraphicsSetAbort(GpGraphics *g, void *) { return gp_obj_valid(g, GP_KIND_GRAPHICS) ? Ok : InvalidParameter; }
/* ImageItemData: embedded items (EXIF thumbnails, ...); Titania's decoders expose none */
struct ImageItemData_ { UINT Size, Position; void *Desc; UINT DescSize; void *Data; UINT DataSize; UINT Cookie; };
static WINAPI GpStatus tt_GdipFindFirstImageItem(GpImage *img, ImageItemData_ *item)
{
    if (!img || !item) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    return PropertyNotFound;   /* Windows: no items in the image */
}
static WINAPI GpStatus tt_GdipFindNextImageItem(GpImage *img, ImageItemData_ *item)
{
    if (!img || !item) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    return PropertyNotFound;
}
static WINAPI GpStatus tt_GdipGetImageItemData(GpImage *img, ImageItemData_ *item)
{
    if (!img || !item) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    return InvalidParameter;   /* no item was found to read */
}
static WINAPI GpStatus tt_GdipCreateStreamOnFile(const WCHAR *name, UINT access, IStream_ **out)
{
    (void)name; (void)access; (void)out;
    return NotImplemented;
}
static WINAPI GpStatus tt_GdipSaveAddImage(GpImage *img, GpImage *add, const void *params)
{
    return gp_save_add((GpBitmap *)img, (GpBitmap *)add, params);
}
static WINAPI GpStatus tt_GdipSaveAdd(GpImage *img, const void *params) { return gp_save_add((GpBitmap *)img, (GpBitmap *)img, params); }

TT_EXPORTS("gdiplus", gdiplus_image_more,
    TT_X(GdipGetPropertyCount), TT_X(GdipGetPropertyIdList), TT_X(GdipGetPropertyItemSize), TT_X(GdipGetPropertyItem),
    TT_X(GdipGetPropertySize), TT_X(GdipGetAllPropertyItems), TT_X(GdipSetPropertyItem), TT_X(GdipRemovePropertyItem),
    TT_X(GdipImageRotateFlip), TT_X(GdipGetImageThumbnail), TT_X(GdipGetEncoderParameterListSize), TT_X(GdipGetEncoderParameterList),
    TT_X(GdipCreateBitmapFromGdiDib), TT_X(GdipCreateBitmapFromResource), TT_X(GdipCreateBitmapFromDirectDrawSurface),
    TT_X(GdipCreateCachedBitmap), TT_X(GdipDeleteCachedBitmap), TT_X(GdipDrawCachedBitmap),
    TT_X(GdipCreateHalftonePalette), TT_X(GdipInitializePalette), TT_X(GdipBitmapGetHistogramSize), TT_X(GdipBitmapGetHistogram),
    TT_X(GdipBitmapConvertFormat), TT_X(GdipCreateEffect), TT_X(GdipDeleteEffect), TT_X(GdipGetEffectParameterSize),
    TT_X(GdipGetEffectParameters), TT_X(GdipSetEffectParameters), TT_X(GdipBitmapApplyEffect), TT_X(GdipBitmapCreateApplyEffect),
    TT_X(GdipDrawImageFX), TT_X(GdipTestControl), TT_X(GdipImageForceValidation), TT_X(GdipImageSetAbort), TT_X(GdipGraphicsSetAbort),
    TT_X(GdipFindFirstImageItem), TT_X(GdipFindNextImageItem), TT_X(GdipGetImageItemData), TT_X(GdipCreateStreamOnFile),
    TT_X(GdipSaveAdd), TT_X(GdipSaveAddImage))
