/*
 * WIC decoders written for Titania: GIF (frames, palettes, transparency, interlace, the LSD/IMD/GCE/
 * APE/comment metadata GDI+ reads for animation), ICO/CUR (PNG and DIB entries, AND masks), TIFF
 * (strips: none/PackBits/LZW/Deflate, predictor 2; gray, palette, RGB(A), CMYK; IFD metadata) and
 * DDS (BC1-BC3 decoded to 32bppPBGRA, uncompressed formats, arrays/cubes/mips/volumes,
 * IWICDdsDecoder/IWICDdsFrameDecode raw blocks).
 */
#include "wic.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <zlib.h>
#include <algorithm>
#include <new>
#include <unordered_set>

static inline uint16_t le16(const BYTE *p) { return tt_rd16_le(p); }
static inline uint32_t le32(const BYTE *p) { return tt_rd32_le(p); }
static inline unsigned div255(unsigned x) { x += 128; return (x + (x >> 8)) >> 8; }   /* round(x / 255) for x <= 65025 */

static wic_item named(const char *name, PROPVARIANT v)
{
    wic_item it; memset(&it, 0, sizeof it);
    WCHAR w[40]; size_t i = 0;
    for (; name[i] && i < 39; i++) w[i] = (WCHAR)name[i];
    w[i] = 0;
    it.id = wic_pv_wstr(w); it.value = v;
    return it;
}
static PROPVARIANT pv_bool(bool b) { return wic_pv_ui(VT_BOOL, b ? 1 : 0); }

/* ===================================================================== GIF */
namespace {
class GifBackend final : public wic_decoder_backend {
public:
    std::vector<WICColor> gpal; bool has_gpal = false;
    std::vector<size_t> dec_ext;    /* decoder-level APE and comment extensions (offsets of the 0x21 byte) */
    struct FrameExt { size_t imd = 0, gce = 0; std::vector<size_t> ext; size_t lzw = 0; };
    std::vector<FrameExt> fx;

    static size_t skip_subblocks(const BYTE *p, size_t n, size_t o)
    {
        while (o < n && p[o]) o += 1 + p[o];
        return o < n ? o + 1 : n;
    }
    static bool read_pal(const BYTE *p, size_t n, size_t o, unsigned count, std::vector<WICColor> &c)
    {
        c.clear();
        if (!tt::try_vec_grow(c, count)) return false;
        for (unsigned i = 0; i < count && o + 3 * i + 3 <= n; i++) c.push_back(0xff000000u | p[o + 3 * i] << 16 | p[o + 3 * i + 1] << 8 | p[o + 3 * i + 2]);
        while (c.size() < count) c.push_back(0xff000000u);
        return true;
    }
    HRESULT parse() override
    {
        frames.clear(); gpal.clear(); has_gpal = false; dec_ext.clear(); fx.clear();
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 6 || (memcmp(p, "GIF87a", 6) && memcmp(p, "GIF89a", 6))) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        if (n < 13) return WINCODEC_ERR_STREAMREAD;   /* the screen descriptor cannot be read (Win11 26100) */
        BYTE packed = p[10];
        BYTE par = p[12];
        double gdx = 96.0, gdy = 96.0;
        if (par) gdx = 96.0 * 64.0 / (double)(par + 15);
        size_t o = 13;
        unsigned gcnt = 2u << (packed & 7);
        if (packed & 0x80) { if (!read_pal(p, n, o, gcnt, gpal)) return E_OUTOFMEMORY; has_gpal = true; o += 3 * gcnt; }
        else {
            if (!tt::try_vec_grow(gpal, gcnt)) return E_OUTOFMEMORY;
            gpal.assign(gcnt, 0xff000000u);
            if (gcnt > 1) gpal[1] = 0xffffffffu;
            has_gpal = true;
        }
        size_t gce = 0; std::vector<size_t> pending;
        while (o < n) {
            BYTE b = p[o];
            if (b == 0x3b) break;
            if (b == 0x21 && o + 2 <= n) {
                BYTE label = p[o + 1];
                if (label == 0xf9) gce = o;
                else {
                    auto &dst_ext = fx.empty() ? dec_ext : pending;
                    if (!tt::try_vec_grow(dst_ext, dst_ext.size() + 1)) return E_OUTOFMEMORY;
                    dst_ext.push_back(o);
                }
                o = skip_subblocks(p, n, o + 2);
                continue;
            }
            if (b == 0x2c) {
                if (o + 10 > n) break;
                FrameExt e; e.imd = o; e.gce = gce; e.ext = std::move(pending); pending.clear(); gce = 0;
                wic_frame_info f;
                f.w = le16(p + o + 5); f.h = le16(p + o + 7);
                f.dx = gdx; f.dy = gdy;
                BYTE ip = p[o + 9];
                size_t q = o + 10;
                if (ip & 0x80) {
                    unsigned cnt = 2u << (ip & 7);
                    if (!read_pal(p, n, q, cnt, f.pal)) return E_OUTOFMEMORY;
                    q += 3 * cnt;
                } else if (has_gpal) {
                    if (!tt::try_vec_grow(f.pal, gpal.size())) return E_OUTOFMEMORY;
                    f.pal.assign(gpal.begin(), gpal.end());
                } else { bool ok; f.pal = wic_predefined_palette(WICBitmapPaletteTypeFixedGray256, false, &ok); }
                if (e.gce && e.gce + 8 <= n && (p[e.gce + 3] & 1)) {
                    unsigned t = p[e.gce + 6];
                    if (t >= f.pal.size()) {
                        if (!tt::try_vec_grow(f.pal, (size_t)t + 1)) return E_OUTOFMEMORY;
                        f.pal.resize((size_t)t + 1, 0xff000000u);
                    }
                    f.pal[t] &= 0x00ffffff;
                }
                f.has_pal = true;
                f.fmt = &GUID_WICPixelFormat8bppIndexed;
                f.aux[0] = (ip & 0x40) ? 1 : 0;
                e.lzw = q;
                if (q >= n) break;
                o = skip_subblocks(p, n, q + 1);
                if (!f.w || !f.h) continue;
                if (!tt::try_vec_grow(frames, frames.size() + 1) || !tt::try_vec_grow(fx, fx.size() + 1))
                    return E_OUTOFMEMORY;
                frames.push_back(std::move(f)); fx.push_back(std::move(e));
                continue;
            }
            break;   /* garbage: stop like Windows' decoder */
        }
        return S_OK;
    }
    HRESULT decode(UINT i, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[i];
        const BYTE *p = data->p; size_t n = data->n;
        size_t o = fx[i].lzw;
        /* review 116 F2: the frame's indices, sized by its header: checked, and from calloc (E_OUTOFMEMORY, where a
         * std::vector that cannot allocate terminated the process) */
        size_t total;
        wic_buf out;
        if (!wic_alloc_size(f.w, f.h, 1, &total) || !out.alloc(total)) return E_OUTOFMEMORY;
        int minsize = p[o++];
        if (minsize < 1 || minsize > 11) minsize = 8;
        /* LZW over the concatenated sub-blocks */
        int clear = 1 << minsize, eoi = clear + 1, next = clear + 2, csize = minsize + 1;
        /* the code table lives on the heap: as thread_local it grew the binary's static TLS by 16 KiB,
         * and glibc carves static TLS out of every thread's stack, so the 64 KiB native threads
         * (child exit monitor, kuser, IOCP) failed to start and WaitForSingleObject on a child hung */
        struct lzw_table { uint16_t prefix[4096]; BYTE suffix[4096], stack[4097]; };
        std::unique_ptr<lzw_table> tab(new (std::nothrow) lzw_table);
        if (!tab) return E_OUTOFMEMORY;
        uint16_t *prefix = tab->prefix; BYTE *suffix = tab->suffix, *stack = tab->stack;
        for (int k = 0; k < clear; k++) { prefix[k] = 0xffff; suffix[k] = (BYTE)k; }
        uint32_t bits = 0; int nbits = 0; size_t blk = 0;
        int old = -1; BYTE first = 0; size_t pos = 0;
        while (pos < total) {
            while (nbits < csize) {
                if (!blk) { if (o >= n || !p[o]) goto done; blk = p[o++]; }
                if (o >= n) goto done;
                bits |= (uint32_t)p[o++] << nbits; nbits += 8; blk--;
            }
            int code = bits & ((1 << csize) - 1); bits >>= csize; nbits -= csize;
            if (code == clear) { next = clear + 2; csize = minsize + 1; old = -1; continue; }
            if (code == eoi) break;
            int sp = 0, c = code;
            if (old < 0) { if (code >= clear) break; out.p[pos++] = suffix[code]; first = suffix[code]; old = code; continue; }
            if (code >= next) { if (code > next) break; stack[sp++] = first; c = old; }
            while (c >= clear && sp < 4096) { stack[sp++] = suffix[c]; c = prefix[c]; }
            stack[sp++] = suffix[c]; first = suffix[c];
            while (sp && pos < total) out.p[pos++] = stack[--sp];
            if (next < 4096) { prefix[next] = (uint16_t)old; suffix[next] = first; next++; if (next == (1 << csize) && csize < 12) csize++; }
            old = code;
        }
    done:
        if (f.aux[0]) {   /* interlaced: passes 0/8, 4/8, 2/4, 1/2 */
            static const int start[4] = { 0, 4, 2, 1 }, step[4] = { 8, 8, 4, 2 };
            UINT src = 0;
            for (int pass = 0; pass < 4; pass++)
                for (UINT y = start[pass]; y < f.h; y += step[pass], src++)
                    if (!tt_probe_poke_copy(dst + (size_t)y * stride, out.p + (size_t)src * f.w, f.w))
                        return E_INVALIDARG;
        } else {
            for (UINT y = 0; y < f.h; y++)
                if (!tt_probe_poke_copy(dst + (size_t)y * stride, out.p + (size_t)y * f.w, f.w))
                    return E_INVALIDARG;
        }
        return S_OK;
    }
    IWICMetadataReader_ *ext_reader(size_t o)
    {
        const BYTE *p = data->p; size_t n = data->n;
        std::vector<wic_item> items;
        if (!tt::try_vec_grow(items, 2)) return nullptr;
        if (p[o + 1] == 0xfe) {
            std::string s;
            for (size_t q = o + 2; q < n && p[q]; q += 1 + p[q]) {
                size_t l = std::min<size_t>(p[q], n - q - 1), need = 0;
                if (__builtin_add_overflow(s.size(), l, &need) || !tt::try_str_reserve(s, need)) return nullptr;
                s.append((const char *)p + q + 1, l);
            }
            items.push_back(named("TextEntry", wic_pv_str(s.c_str(), s.size())));
            return wic_meta_reader(GUID_MetadataFormatGifComment, std::move(items));
        }
        if (p[o + 1] == 0xff) {
            size_t q = o + 2;
            BYTE app[11] = {};
            if (q < n && p[q] == 11 && q + 12 <= n) memcpy(app, p + q + 1, 11);
            q += (q < n ? p[q] : 0) + 1;
            std::vector<BYTE> d;
            for (; q < n && p[q]; q += 1 + p[q]) {
                size_t l = std::min<size_t>(p[q], n - q - 1), need = 0;
                if (__builtin_add_overflow(d.size(), l + 1, &need) || !tt::try_vec_grow(d, need)) return nullptr;
                d.push_back(p[q]);
                d.insert(d.end(), p + q + 1, p + q + 1 + l);
            }
            items.push_back(named("Application", wic_pv_blob(VT_VECTOR | VT_UI1, app, 11)));
            items.push_back(named("Data", wic_pv_blob(VT_VECTOR | VT_UI1, d.data(), d.size())));
            return wic_meta_reader(GUID_MetadataFormatAPE, std::move(items));
        }
        size_t end = skip_subblocks(p, n, o + 2);
        wic_item it = {};
        it.value = wic_pv_blob(VT_BLOB, p + o, end - o);
        items.push_back(it);
        return wic_meta_reader(GUID_MetadataFormatUnknown, std::move(items));
    }
    bool decoder_meta(std::vector<IWICMetadataReader_ *> &out) override
    {
        const size_t base = out.size();
        auto fail = [&]() { while (out.size() > base) { out.back()->Release(); out.pop_back(); } return false; };
        const BYTE *p = data->p;
        std::vector<wic_item> items;
        if (!tt::try_vec_grow(items, 9)) return fail();
        BYTE packed = p[10];
        items.push_back(named("Signature", wic_pv_blob(VT_VECTOR | VT_UI1, p, 6)));
        items.push_back(named("Width", wic_pv_ui(VT_UI2, le16(p + 6))));
        items.push_back(named("Height", wic_pv_ui(VT_UI2, le16(p + 8))));
        items.push_back(named("GlobalColorTableFlag", pv_bool(packed & 0x80)));
        items.push_back(named("ColorResolution", wic_pv_ui(VT_UI1, (packed >> 4) & 7)));
        items.push_back(named("SortFlag", pv_bool(packed & 8)));
        items.push_back(named("GlobalColorTableSize", wic_pv_ui(VT_UI1, packed & 7)));
        items.push_back(named("BackgroundColorIndex", wic_pv_ui(VT_UI1, p[11])));
        items.push_back(named("PixelAspectRatio", wic_pv_ui(VT_UI1, p[12])));
        if (auto *mr = wic_meta_reader(GUID_MetadataFormatLSD, std::move(items))) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { mr->Release(); return fail(); }
            out.push_back(mr);
        }
        for (size_t o : dec_ext) if (auto *mr = ext_reader(o)) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { mr->Release(); return fail(); }
            out.push_back(mr);
        }
        return true;
    }
    bool frame_meta(UINT i, std::vector<IWICMetadataReader_ *> &out) override
    {
        const size_t base = out.size();
        auto fail = [&]() { while (out.size() > base) { out.back()->Release(); out.pop_back(); } return false; };
        const BYTE *p = data->p;
        const FrameExt &e = fx[i];
        std::vector<wic_item> items;
        if (!tt::try_vec_grow(items, 8)) return fail();
        const BYTE *d = p + e.imd;
        items.push_back(named("Left", wic_pv_ui(VT_UI2, le16(d + 1))));
        items.push_back(named("Top", wic_pv_ui(VT_UI2, le16(d + 3))));
        items.push_back(named("Width", wic_pv_ui(VT_UI2, le16(d + 5))));
        items.push_back(named("Height", wic_pv_ui(VT_UI2, le16(d + 7))));
        items.push_back(named("LocalColorTableFlag", pv_bool(d[9] & 0x80)));
        items.push_back(named("InterlaceFlag", pv_bool(d[9] & 0x40)));
        items.push_back(named("SortFlag", pv_bool(d[9] & 0x20)));
        items.push_back(named("LocalColorTableSize", wic_pv_ui(VT_UI1, d[9] & 7)));
        if (auto *mr = wic_meta_reader(GUID_MetadataFormatIMD, std::move(items))) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { mr->Release(); return fail(); }
            out.push_back(mr);
        }
        if (e.gce && e.gce + 8 <= data->n) {
            const BYTE *g = p + e.gce + 3;
            std::vector<wic_item> gi;
            if (!tt::try_vec_grow(gi, 5)) return fail();
            gi.push_back(named("Disposal", wic_pv_ui(VT_UI1, (g[0] >> 2) & 7)));
            gi.push_back(named("UserInputFlag", pv_bool(g[0] & 2)));
            gi.push_back(named("TransparencyFlag", pv_bool(g[0] & 1)));
            gi.push_back(named("Delay", wic_pv_ui(VT_UI2, le16(g + 1))));
            gi.push_back(named("TransparentColorIndex", wic_pv_ui(VT_UI1, g[3])));
            if (auto *mr = wic_meta_reader(GUID_MetadataFormatGCE, std::move(gi))) {
                if (!tt::try_vec_grow(out, out.size() + 1)) { mr->Release(); return fail(); }
                out.push_back(mr);
            }
        }
        for (size_t o : e.ext) if (auto *mr = ext_reader(o)) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { mr->Release(); return fail(); }
            out.push_back(mr);
        }
        return true;
    }
    bool global_palette(std::vector<WICColor> &out) override
    {
        if (!has_gpal) return false;
        if (!tt::try_vec_grow(out, gpal.size())) return false;
        out.assign(gpal.begin(), gpal.end());
        UINT idx = active_frame < fx.size() ? active_frame : 0;
        if (idx < fx.size()) {
            const BYTE *p = data->p; size_t n = data->n;
            size_t gce = fx[idx].gce;
            if (gce && gce + 8 <= n && (p[gce + 3] & 1)) {
                unsigned t = p[gce + 6];
                if (t < out.size()) out[t] &= 0x00ffffffu;
            }
        }
        return true;
    }
    DWORD caps() override { return 2 | 8; }
};

/* ===================================================================== ICO / CUR */
static const BYTE png_sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };

class IcoBackend final : public wic_decoder_backend {
public:
    HRESULT parse() override
    {
        frames.clear();
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 6) return WINCODEC_ERR_STREAMREAD;
        unsigned count = le16(p + 4);
        if (!count) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;   /* no images: not an icon (Win11 26100) */
        if (n < 6 + 16 * (size_t)count) return WINCODEC_ERR_BADIMAGE;
        if (!tt::try_vec_grow(frames, count)) return E_OUTOFMEMORY;
        for (unsigned i = 0; i < count; i++) {
            const BYTE *e = p + 6 + 16 * i;
            wic_frame_info f;
            f.len = le32(e + 8); f.off = le32(e + 12);
            if (f.off >= n || f.len > n - f.off) return WINCODEC_ERR_BADIMAGE;
            const BYTE *d = p + f.off;
            if (f.len >= 33 && !memcmp(d, png_sig, 8)) {
                UINT pw = (UINT)d[16] << 24 | d[17] << 16 | d[18] << 8 | d[19];
                UINT ph = (UINT)d[20] << 24 | d[21] << 16 | d[22] << 8 | d[23];
                if (!pw || !ph || pw > INT32_MAX || ph > INT32_MAX) return WINCODEC_ERR_BADIMAGE;
                f.w = pw; f.h = ph; f.aux[0] = 1;
            } else if (f.len >= 40 && le32(d) >= 40 && le32(d) <= f.len) {
                int32_t bw = (int32_t)le32(d + 4), bh = (int32_t)le32(d + 8);
                if (bw <= 0 || bh < 2) return WINCODEC_ERR_BADIMAGE;
                f.w = (UINT)bw; f.h = (UINT)(bh / 2);
            } else return WINCODEC_ERR_BADIMAGE;
            f.fmt = &GUID_WICPixelFormat32bppBGRA;
            frames.push_back(std::move(f));
        }
        return S_OK;
    }
    HRESULT decode(UINT i, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[i];
        const BYTE *d = data->p + f.off; size_t n = f.len;
        if (f.aux[0]) {
            wic_buf px; UINT w, h;
            HRESULT hr = wic_png_to_bgra(d, n, px, w, h);
            if (FAILED(hr)) return hr;
            size_t cw = (size_t)std::min(w, f.w) * 4;
            for (UINT y = 0; y < std::min(h, f.h); y++)
                if (!tt_probe_poke_copy(dst + (size_t)y * stride, px.p + (size_t)y * w * 4, cw))
                    return E_INVALIDARG;
            return S_OK;
        }
        if (n < 40) return WINCODEC_ERR_BADIMAGE;
        UINT hs = le32(d), w = f.w, h = f.h, bpp = le16(d + 14);
        if (hs < 40 || hs > n) return WINCODEC_ERR_BADIMAGE;
        if (le32(d + 16) != 0 && le32(d + 16) != 3) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        if (bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return WINCODEC_ERR_BADIMAGE;
        UINT ncol = bpp <= 8 ? (le32(d + 32) ? std::min<UINT>(le32(d + 32), 256) : 1u << bpp) : 0;
        uint64_t po = hs, xo = po + (uint64_t)ncol * 4;
        /* 64-bit offsets: the row bounds check must see the real row size and position (no 32-bit size_t wrap) */
        uint64_t xstride = 0, astride = 0;
        if (!tt_dib_stride(w, bpp, &xstride) || !tt_dib_stride(w, 1u, &astride)) return WINCODEC_ERR_BADIMAGE;
        if (xstride && h > (UINT64_MAX - xo) / xstride) return WINCODEC_ERR_BADIMAGE;
        uint64_t ao = xo + xstride * h;
        bool has_alpha = false;
        if (bpp == 32) {
            for (UINT y = 0; y < h && !has_alpha; y++) {
                uint64_t so = xo + (uint64_t)(h - 1 - y) * xstride;
                if (so <= n && xstride <= n - so) {
                    const BYTE *src = d + so;
                    for (UINT x = 0; x < w; x++) if (src[4 * x + 3]) { has_alpha = true; break; }
                }
            }
        }
        size_t row_bytes = 0;
        wic_buf row;
        if (!wic_alloc_size(w, 1, 4, &row_bytes) || !row.alloc(row_bytes)) return E_OUTOFMEMORY;
        for (UINT y = 0; y < h; y++) {
            uint64_t so = xo + (uint64_t)(h - 1 - y) * xstride;
            bool in = so <= n && xstride <= n - so;
            const BYTE *src = in ? d + so : d;
            BYTE *o = row.p;
            for (UINT x = 0; x < w; x++) {
                BYTE b = 0, g = 0, r = 0, a = 255;
                if (!in) { b = g = r = 0; }
                else if (bpp <= 8) {
                    unsigned idx = bpp == 8 ? src[x] : bpp == 4 ? (src[x / 2] >> (x & 1 ? 0 : 4)) & 15 : bpp == 2 ? (src[x / 4] >> (6 - 2 * (x & 3))) & 3 : (src[x / 8] >> (7 - (x & 7))) & 1;
                    if (idx < ncol && po <= n && (uint64_t)idx * 4 + 3 <= n - po) { b = d[po + 4 * idx]; g = d[po + 4 * idx + 1]; r = d[po + 4 * idx + 2]; }
                } else if (bpp == 16) { unsigned v = le16(src + 2 * x); b = (BYTE)((v & 31) << 3 | (v & 31) >> 2); g = (BYTE)(((v >> 5) & 31) << 3 | ((v >> 5) & 31) >> 2); r = (BYTE)(((v >> 10) & 31) << 3 | ((v >> 10) & 31) >> 2); }
                else if (bpp == 24) { b = src[3 * x]; g = src[3 * x + 1]; r = src[3 * x + 2]; }
                else if (bpp == 32) { b = src[4 * x]; g = src[4 * x + 1]; r = src[4 * x + 2]; a = src[4 * x + 3]; }
                o[4 * x] = b; o[4 * x + 1] = g; o[4 * x + 2] = r; o[4 * x + 3] = a;
            }
            if (!has_alpha) {   /* the AND mask: set bits are transparent */
                if (astride && (uint64_t)(h - 1 - y) > (UINT64_MAX - ao) / astride) {
                    for (UINT x = 0; x < w; x++) o[4 * x + 3] = 255;
                } else {
                    uint64_t ro = ao + (uint64_t)(h - 1 - y) * astride;
                    for (UINT x = 0; x < w; x++) {
                        bool t = ro < n && (uint64_t)(x / 8) < n - ro && ((d[ro + x / 8] >> (7 - (x & 7))) & 1);
                        if (t) { o[4 * x] = o[4 * x + 1] = o[4 * x + 2] = 0; o[4 * x + 3] = 0; }
                        else o[4 * x + 3] = 255;
                    }
                }
            }
            if (!tt_probe_poke_copy(dst + (size_t)y * stride, o, row_bytes)) return E_INVALIDARG;
        }
        return S_OK;
    }
    bool frame_thumbnail_is_self() override { return true; }
};

/* ===================================================================== TIFF */
class TiffBackend final : public wic_decoder_backend {
public:
    bool le = true;
    struct Ifd {
        size_t off; UINT bps = 1, spp = 1, comp = 1, photo = 1, predictor = 1, planar = 1, extra = 0, rps = 0xffffffff;
        UINT tile_w = 0, tile_h = 0;
        std::vector<uint32_t> strips, counts, tile_offs, tile_counts;
        std::vector<uint16_t> cmap;
        bool tiled = false;
    };
    std::vector<Ifd> ifds;
    uint16_t g16(const BYTE *p) const { return le ? le16(p) : (uint16_t)(p[0] << 8 | p[1]); }
    uint32_t g32(const BYTE *p) const { return le ? le32(p) : ((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }
    HRESULT parse() override
    {
        le = true; frames.clear(); ifds.clear();
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 8 || !((p[0] == 'I' && p[1] == 'I' && p[2] == 42 && !p[3]) || (p[0] == 'M' && p[1] == 'M' && !p[2] && p[3] == 42))) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        le = p[0] == 'I';
        uint32_t off = g32(p + 4);
        /* offsets in 64 bits: an IFD offset near 4 GiB wrapped the bounds checks (bug: read at p + 0xffffffff) */
        std::unordered_set<uint32_t> seen_ifds;
        while (off && (uint64_t)off + 2 <= n) {
            if (seen_ifds.count(off)) break;
            if (!tt::try_hash_insert_probe(seen_ifds)) return E_OUTOFMEMORY;
            seen_ifds.insert(off);
            Ifd d; d.off = off;
            wic_frame_info f;
            unsigned cnt = g16(p + off);
            if (!cnt || (uint64_t)off + 2 + 12 * (uint64_t)cnt > n) return WINCODEC_ERR_BADHEADER;
            double xr = 0, yr = 0; unsigned unit = 2; uint32_t subfiletype = 0;
            for (unsigned i = 0; i < cnt; i++) {
                const BYTE *e = p + off + 2 + 12 * i;
                uint16_t tag = g16(e), type = g16(e + 2); uint32_t c = g32(e + 4);
                if (tag == 320 && c > 65536u * 3u) return WINCODEC_ERR_BADHEADER;
                unsigned es = type == 3 ? 2 : type == 4 ? 4 : type == 5 ? 8 : 1;
                const BYTE *v = (uint64_t)es * c <= 4 ? e + 8 : (g32(e + 8) + (uint64_t)es * c <= n ? p + g32(e + 8) : nullptr);
                if (!v) continue;   /* a RATIONAL needs c >= 1: with c = 0 v is the 4-byte inline field */
                auto val = [&](uint32_t k) -> uint32_t { return type == 3 ? g16(v + 2 * k) : type == 4 ? g32(v + 4 * k) : v[k]; };
                switch (tag) {
                case 254: subfiletype = val(0); break;
                case 256: f.w = val(0); break;
                case 257: f.h = val(0); break;
                case 258: d.bps = val(0); break;
                case 259: d.comp = val(0); break;
                case 262: d.photo = val(0); break;
                case 273: {
                    d.strips.clear();
                    size_t sb = 0;
                    if (c && (!tt::checked_mul((size_t)c, sizeof(uint32_t), &sb) || !tt::try_alloc_probe(sb))) return E_OUTOFMEMORY;
                    d.strips.reserve(c);
                    for (uint32_t k = 0; k < c; k++) d.strips.push_back(val(k));
                    break;
                }
                case 277: d.spp = val(0); break;
                case 278: d.rps = val(0); break;
                case 279: {
                    d.counts.clear();
                    size_t sb = 0;
                    if (c && (!tt::checked_mul((size_t)c, sizeof(uint32_t), &sb) || !tt::try_alloc_probe(sb))) return E_OUTOFMEMORY;
                    d.counts.reserve(c);
                    for (uint32_t k = 0; k < c; k++) d.counts.push_back(val(k));
                    break;
                }
                case 282: if (type == 5 && c && g32(v + 4)) xr = (double)g32(v) / g32(v + 4); break;
                case 283: if (type == 5 && c && g32(v + 4)) yr = (double)g32(v) / g32(v + 4); break;
                case 284: d.planar = val(0); break;
                case 296: unit = val(0); break;
                case 317: d.predictor = val(0); break;
                case 320:
                    d.cmap.clear();
                    if (c && !tt::try_vec_grow(d.cmap, c)) return E_OUTOFMEMORY;
                    for (uint32_t k = 0; k < c; k++) d.cmap.push_back((uint16_t)val(k));
                    break;
                case 322: d.tile_w = val(0); d.tiled = true; break;
                case 323: d.tile_h = val(0); d.tiled = true; break;
                case 324: {
                    d.tiled = true; d.tile_offs.clear();
                    size_t tb = 0;
                    if (c && (!tt::checked_mul((size_t)c, sizeof(uint32_t), &tb) || !tt::try_alloc_probe(tb))) return E_OUTOFMEMORY;
                    d.tile_offs.reserve(c);
                    for (uint32_t k = 0; k < c; k++) d.tile_offs.push_back(val(k));
                    break;
                }
                case 325: {
                    d.tiled = true; d.tile_counts.clear();
                    size_t tb = 0;
                    if (c && (!tt::checked_mul((size_t)c, sizeof(uint32_t), &tb) || !tt::try_alloc_probe(tb))) return E_OUTOFMEMORY;
                    d.tile_counts.reserve(c);
                    for (uint32_t k = 0; k < c; k++) d.tile_counts.push_back(val(k));
                    break;
                }
                case 338: d.extra = val(0); break;
                }
            }
            uint32_t next = (uint64_t)off + 2 + 12 * (uint64_t)cnt + 4 <= n ? g32(p + off + 2 + 12 * cnt) : 0;
            if (subfiletype & 1) { off = next; continue; }
            if (xr > 0 && yr > 0) { if (unit == 3) { xr *= 2.54; yr *= 2.54; } f.dx = xr; f.dy = yr; }
            const GUID *fmt = nullptr;
            if (d.photo <= 1 && d.spp == 1) fmt = d.bps == 1 ? &GUID_WICPixelFormatBlackWhite : d.bps == 2 ? &GUID_WICPixelFormat2bppGray : d.bps == 4 ? &GUID_WICPixelFormat4bppGray : d.bps == 8 ? &GUID_WICPixelFormat8bppGray : d.bps == 16 ? &GUID_WICPixelFormat16bppGray : d.bps == 32 ? &GUID_WICPixelFormat32bppGrayFloat : nullptr;
            else if (d.photo <= 1 && d.spp == 2 && d.bps == 8) fmt = d.extra == 1 ? &GUID_WICPixelFormat32bppPBGRA : &GUID_WICPixelFormat32bppBGRA;
            else if (d.photo == 2 && d.spp == 3) fmt = (d.bps == 1 || d.bps == 2 || d.bps == 4 || d.bps == 8) ? &GUID_WICPixelFormat24bppBGR : d.bps == 16 ? &GUID_WICPixelFormat48bppRGB : d.bps == 32 ? &GUID_WICPixelFormat96bppRGBFloat : nullptr;
            else if (d.photo == 2 && d.spp >= 4 && d.spp <= 0x100000u) fmt = (d.bps == 1 || d.bps == 2 || d.bps == 4 || d.bps == 8) ? (d.extra == 1 ? &GUID_WICPixelFormat32bppPBGRA : &GUID_WICPixelFormat32bppBGRA) : d.bps == 16 ? (d.extra == 1 ? &GUID_WICPixelFormat64bppPRGBA : &GUID_WICPixelFormat64bppRGBA) : d.bps == 32 ? (d.extra == 1 ? &GUID_WICPixelFormat128bppPRGBAFloat : &GUID_WICPixelFormat128bppRGBAFloat) : nullptr;
            else if (d.photo == 3 && d.spp == 1 && (d.bps == 1 || d.bps == 2 || d.bps == 4 || d.bps == 8)) {
                fmt = d.bps == 1 ? &GUID_WICPixelFormat1bppIndexed : d.bps == 2 ? &GUID_WICPixelFormat2bppIndexed : d.bps == 4 ? &GUID_WICPixelFormat4bppIndexed : &GUID_WICPixelFormat8bppIndexed;
                unsigned nc = 1u << d.bps;
                if (d.cmap.size() >= 3 * nc) {
                    if (!tt::try_vec_grow(f.pal, nc)) return E_OUTOFMEMORY;
                    for (unsigned k = 0; k < nc; k++) f.pal.push_back(0xff000000u | (WICColor)(d.cmap[k] >> 8) << 16 | (WICColor)(d.cmap[nc + k] >> 8) << 8 | (d.cmap[2 * nc + k] >> 8));
                }
                else { bool ok; f.pal = wic_predefined_palette(d.bps == 1 ? WICBitmapPaletteTypeFixedBW : d.bps == 2 ? WICBitmapPaletteTypeFixedGray4 : d.bps == 4 ? WICBitmapPaletteTypeFixedGray16 : WICBitmapPaletteTypeFixedGray256, false, &ok); }
                f.has_pal = true;
            } else if (d.photo == 5 && d.spp == 4) fmt = d.bps == 8 ? &GUID_WICPixelFormat32bppCMYK : d.bps == 16 ? &GUID_WICPixelFormat64bppCMYK : nullptr;
            if (!f.w || !f.h || !fmt) { if (frames.empty() && ifds.empty() && !fmt && f.w) return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT; }
            else if (d.tiled ? (!d.tile_w || !d.tile_h || d.tile_offs.empty() || d.tile_counts.empty())
                             : d.strips.empty()) {
                return WINCODEC_ERR_BADHEADER;
            } else {
                if (!tt::try_vec_grow(frames, frames.size() + 1) || !tt::try_vec_grow(ifds, ifds.size() + 1))
                    return E_OUTOFMEMORY;
                f.fmt = fmt; frames.push_back(std::move(f)); ifds.push_back(std::move(d));
            }
            off = next;
        }
        if (frames.empty()) return WINCODEC_ERR_BADHEADER;
        return S_OK;
    }
    /* the decompressors write at most want bytes to o and return how many */
    static size_t unpackbits(const BYTE *s, size_t n, BYTE *o, size_t want)
    {
        size_t i = 0, got = 0;
        while (i < n && got < want) {
            int8_t c = (int8_t)s[i++];
            if (c >= 0) {
                size_t l = std::min({ (size_t)c + 1, n - i, want - got });
                memcpy(o + got, s + i, l); got += l; i += (size_t)c + 1;
            } else if (c != -128) {
                if (i >= n) break;
                size_t l = std::min((size_t)(1 - c), want - got);
                memset(o + got, s[i++], l); got += l;
            }
        }
        return got;
    }
    static HRESULT unlzw(const BYTE *s, size_t n, BYTE *o, size_t want, size_t *out)
    {
        struct lzw_table { uint16_t prefix[4096]; BYTE suffix[4096], stack[4097]; };
        std::unique_ptr<lzw_table> tab(new (std::nothrow) lzw_table);
        if (!tab) return E_OUTOFMEMORY;
        uint16_t *prefix = tab->prefix; BYTE *suffix = tab->suffix, *stack = tab->stack;
        for (int k = 0; k < 256; k++) { prefix[k] = 0xffff; suffix[k] = (BYTE)k; }
        int next = 258, csize = 9; uint32_t bits = 0; int nb = 0; size_t i = 0, got = 0; int old = -1; BYTE first = 0;
        *out = 0;
        while (got < want) {
            while (nb < csize) { if (i >= n) { *out = got; return S_OK; } bits = (bits << 8) | s[i++]; nb += 8; }
            int code = (int)((bits >> (nb - csize)) & ((1u << csize) - 1)); nb -= csize;
            if (code == 256) { next = 258; csize = 9; old = -1; continue; }
            if (code == 257) break;
            if (code > next || (old < 0 && code >= 256)) return WINCODEC_ERR_BADIMAGE;
            int sp = 0, c = code;
            if (code == next) { stack[sp++] = first; c = old; }
            while (c >= 258 && sp < 4096) { stack[sp++] = suffix[c]; c = prefix[c]; }
            stack[sp++] = suffix[c]; first = suffix[c];
            while (sp && got < want) o[got++] = stack[--sp];
            if (old >= 0 && next < 4096) { prefix[next] = (uint16_t)old; suffix[next] = first; next++; }
            old = code;
            /* TIFF LZW switches code width one code early */
            if (next + 1 >= (1 << csize) && csize < 12) csize++;
        }
        *out = got;
        return S_OK;
    }
    static void copy_bits_row(BYTE *dst, uint64_t dst_bit, const BYTE *src, uint64_t nbits)
    {
        if ((dst_bit & 7u) == 0 && (nbits & 7u) == 0) {
            memcpy(dst + (size_t)(dst_bit >> 3), src, (size_t)(nbits >> 3));
            return;
        }
        for (uint64_t b = 0; b < nbits; b++) {
            BYTE bit = (src[(size_t)(b >> 3)] >> (7u - (b & 7u))) & 1u;
            uint64_t db = dst_bit + b;
            BYTE mask = (BYTE)(1u << (7u - (db & 7u)));
            if (bit) dst[(size_t)(db >> 3)] |= mask;
            else dst[(size_t)(db >> 3)] &= (BYTE)~mask;
        }
    }
    static void scatter_subbyte_plane(BYTE *dst_row, const BYTE *src_row, UINT x0, UINT copy_w, UINT bps, UINT spp, UINT c)
    {
        const UINT mask = (1u << bps) - 1u;
        for (UINT x = 0; x < copy_w; x++) {
            uint64_t sbit = (uint64_t)x * bps;
            UINT val = (src_row[(size_t)(sbit >> 3)] >> (8u - bps - (sbit & 7u))) & mask;
            uint64_t dbit = ((uint64_t)(x0 + x) * spp + c) * bps;
            UINT shift = 8u - bps - (UINT)(dbit & 7u);
            dst_row[(size_t)(dbit >> 3)] = (BYTE)((dst_row[(size_t)(dbit >> 3)] & ~(mask << shift)) | (val << shift));
        }
    }
    HRESULT decode(UINT i, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[i];
        const Ifd &d = ifds[i];
        if (d.planar != 1 && d.planar != 2) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        const BYTE *p = data->p; size_t n = data->n;
        uint64_t bits_per_px = 0, row_bits = 0;
        if (!d.spp ||
            __builtin_mul_overflow((uint64_t)d.bps, (uint64_t)d.spp, &bits_per_px) ||
            __builtin_mul_overflow((uint64_t)f.w, bits_per_px, &row_bits) ||
            __builtin_add_overflow(row_bits, 7ull, &row_bits))
            return WINCODEC_ERR_BADIMAGE;
        uint64_t srb64 = row_bits / 8;
        /* a sample row past 4 GiB cannot be decoded */
        if (!srb64 || srb64 > UINT32_MAX) return WINCODEC_ERR_BADIMAGE;
        UINT srb = (UINT)srb64;
        /* review R2: the samples of the whole frame, sized by the header (many samples per pixel make them far
         * larger than the frame the caller holds): a size past what can be allocated is E_OUTOFMEMORY, and the
         * buffer comes from malloc (a std::vector that cannot allocate terminated the process) */
        size_t want;
        wic_buf raw;
        if (!wic_alloc_size(srb, f.h, 1, &want)) return E_OUTOFMEMORY;
        if (d.spp > 256u) return WINCODEC_ERR_BADIMAGE;
        if (!raw.alloc(want)) return E_OUTOFMEMORY;
        auto decomp_chunk = [&](const std::vector<uint32_t> &offs, const std::vector<uint32_t> &cnts,
                                uint64_t sidx, BYTE *o, size_t chunk_want) -> HRESULT {
            if (sidx >= offs.size()) return S_OK;
            size_t so = offs[(size_t)sidx], sc = sidx < cnts.size() ? cnts[(size_t)sidx] : n - so;
            if (so >= n) return S_OK;
            sc = std::min(sc, n - so);
            switch (d.comp) {
            case 1: memcpy(o, p + so, std::min(n - so, chunk_want)); return S_OK;
            case 32773: unpackbits(p + so, sc, o, chunk_want); return S_OK;
            case 5: { size_t l; return unlzw(p + so, sc, o, chunk_want, &l); }
            case 8: case 32946: {
                uLongf len = (uLongf)chunk_want;
                int r = uncompress(o, &len, p + so, (uLong)sc);
                return (r != Z_OK && r != Z_BUF_ERROR) ? WINCODEC_ERR_BADIMAGE : S_OK;
            }
            default: return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            }
        };
        auto swap_and_unpredict = [&](BYTE *buf, size_t buf_sz, UINT row_w, UINT row_h, UINT row_bytes, UINT row_spp) -> HRESULT {
            if (!le && d.bps == 16) for (size_t k = 0; k + 1 < buf_sz; k += 2) std::swap(buf[k], buf[k + 1]);
            if (!le && d.bps == 32) for (size_t k = 0; k + 3 < buf_sz; k += 4) { std::swap(buf[k], buf[k + 3]); std::swap(buf[k + 1], buf[k + 2]); }
            if (d.predictor == 2 && (d.bps == 8 || d.bps == 16)) {
                uint64_t samples = 0;
                if (__builtin_mul_overflow((uint64_t)row_w, (uint64_t)row_spp, &samples) ||
                    samples > (uint64_t)row_bytes / (d.bps / 8))
                    return WINCODEC_ERR_BADIMAGE;
                for (UINT y = 0; y < row_h; y++) {
                    BYTE *r = buf + (size_t)y * row_bytes;
                    if (d.bps == 8) for (uint64_t x = row_spp; x < samples; x++) r[x] = (BYTE)(r[x] + r[x - row_spp]);
                    else { uint16_t *r16 = (uint16_t *)(void *)r; for (uint64_t x = row_spp; x < samples; x++) r16[x] = (uint16_t)(r16[x] + r16[x - row_spp]); }
                }
            }
            return S_OK;
        };

        if (d.tiled) {
            if (!d.tile_w || !d.tile_h || d.tile_offs.empty()) return WINCODEC_ERR_BADIMAGE;
            uint64_t tiles_x = ((uint64_t)f.w - 1) / d.tile_w + 1;
            uint64_t tiles_y = ((uint64_t)f.h - 1) / d.tile_h + 1;
            uint64_t tiles_per_plane = 0;
            if (__builtin_mul_overflow(tiles_x, tiles_y, &tiles_per_plane)) return WINCODEC_ERR_BADIMAGE;
            UINT tile_spp = (d.planar == 2) ? 1u : d.spp;
            uint64_t tbpp = 0, trow_bits = 0;
            if (__builtin_mul_overflow((uint64_t)d.bps, (uint64_t)tile_spp, &tbpp) ||
                __builtin_mul_overflow((uint64_t)d.tile_w, tbpp, &trow_bits) ||
                __builtin_add_overflow(trow_bits, 7ull, &trow_bits))
                return WINCODEC_ERR_BADIMAGE;
            uint64_t trb64 = trow_bits / 8;
            if (!trb64 || trb64 > UINT32_MAX) return WINCODEC_ERR_BADIMAGE;
            UINT trb = (UINT)trb64;
            size_t tile_want = 0;
            if (!wic_alloc_size(trb, d.tile_h, 1, &tile_want)) return E_OUTOFMEMORY;
            wic_buf tile;
            if (!tile.alloc(tile_want)) return E_OUTOFMEMORY;
            UINT nplanes = (d.planar == 2) ? d.spp : 1u;
            if (d.planar == 2 && d.bps != 1 && d.bps != 2 && d.bps != 4 && d.bps != 8 && d.bps != 16 && d.bps != 32)
                return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            bool tile_done = false;
            for (UINT c = 0; c < nplanes && !tile_done; c++) {
                for (uint64_t ty = 0; ty < tiles_y && !tile_done; ty++) {
                    UINT y0 = (UINT)(ty * d.tile_h);
                    UINT copy_h = std::min<UINT>(d.tile_h, f.h - y0);
                    for (uint64_t tx = 0; tx < tiles_x; tx++) {
                        UINT x0 = (UINT)(tx * d.tile_w);
                        UINT copy_w = std::min<UINT>(d.tile_w, f.w - x0);
                        uint64_t tidx = 0;
                        if (__builtin_mul_overflow((uint64_t)c, tiles_per_plane, &tidx) ||
                            __builtin_add_overflow(tidx, ty * tiles_x + tx, &tidx))
                            return WINCODEC_ERR_BADIMAGE;
                        if (tidx >= d.tile_offs.size()) { tile_done = true; break; }
                        memset(tile.p, 0, tile_want);
                        HRESULT hr = decomp_chunk(d.tile_offs, d.tile_counts, tidx, tile.p, tile_want);
                        if (FAILED(hr)) return hr;
                        hr = swap_and_unpredict(tile.p, tile_want, d.tile_w, d.tile_h, trb, tile_spp);
                        if (FAILED(hr)) return hr;
                        if (d.planar == 1) {
                            uint64_t dst_bit = (uint64_t)x0 * bits_per_px;
                            uint64_t copy_bits = (uint64_t)copy_w * bits_per_px;
                            for (UINT r = 0; r < copy_h; r++)
                                copy_bits_row(raw.p + (size_t)(y0 + r) * srb, dst_bit, tile.p + (size_t)r * trb, copy_bits);
                        } else if (d.bps >= 8) {
                            UINT bpc = d.bps / 8;
                            for (UINT r = 0; r < copy_h; r++) {
                                const BYTE *srow = tile.p + (size_t)r * trb;
                                BYTE *drow = raw.p + (size_t)(y0 + r) * srb;
                                for (UINT x = 0; x < copy_w; x++)
                                    memcpy(drow + ((size_t)(x0 + x) * d.spp + c) * bpc, srow + (size_t)x * bpc, bpc);
                            }
                        } else {
                            for (UINT r = 0; r < copy_h; r++)
                                scatter_subbyte_plane(raw.p + (size_t)(y0 + r) * srb, tile.p + (size_t)r * trb,
                                                      x0, copy_w, d.bps, d.spp, c);
                        }
                    }
                }
            }
        } else {
            UINT rps = std::min<UINT>(d.rps ? d.rps : f.h, f.h);
            if (d.planar == 2) {
                if (d.bps != 1 && d.bps != 2 && d.bps != 4 && d.bps != 8 && d.bps != 16 && d.bps != 32)
                    return WINCODEC_ERR_UNSUPPORTEDOPERATION;
                uint64_t prow_bits = 0;
                if (__builtin_mul_overflow((uint64_t)f.w, (uint64_t)d.bps, &prow_bits) ||
                    __builtin_add_overflow(prow_bits, 7ull, &prow_bits))
                    return WINCODEC_ERR_BADIMAGE;
                uint64_t psrb64 = prow_bits / 8;
                if (!psrb64 || psrb64 > UINT32_MAX) return WINCODEC_ERR_BADIMAGE;
                UINT psrb = (UINT)psrb64;
                size_t pwant = 0;
                if (!wic_alloc_size(psrb, f.h, 1, &pwant)) return E_OUTOFMEMORY;
                uint64_t strips_per_plane = ((uint64_t)f.h - 1) / rps + 1;
                for (UINT c = 0; c < d.spp; c++) {
                    wic_buf plane;
                    if (!plane.alloc(pwant)) return E_OUTOFMEMORY;
                    size_t pgot = 0;
                    for (uint64_t s = 0; s < strips_per_plane && pgot < pwant; s++) {
                        size_t sw = std::min<size_t>((size_t)psrb * rps, pwant - pgot);
                        HRESULT hr = decomp_chunk(d.strips, d.counts, (uint64_t)c * strips_per_plane + s, plane.p + pgot, sw);
                        if (FAILED(hr)) return hr;
                        pgot += sw;
                    }
                    HRESULT hr = swap_and_unpredict(plane.p, pwant, f.w, f.h, psrb, 1u);
                    if (FAILED(hr)) return hr;
                    if (d.bps >= 8) {
                        UINT bpc = d.bps / 8;
                        for (UINT y = 0; y < f.h; y++) {
                            const BYTE *src_row = plane.p + (size_t)y * psrb;
                            BYTE *dst_row = raw.p + (size_t)y * srb;
                            for (UINT x = 0; x < f.w; x++)
                                memcpy(dst_row + ((size_t)x * d.spp + c) * bpc, src_row + (size_t)x * bpc, bpc);
                        }
                    } else {
                        for (UINT y = 0; y < f.h; y++)
                            scatter_subbyte_plane(raw.p + (size_t)y * srb, plane.p + (size_t)y * psrb,
                                                  0, f.w, d.bps, d.spp, c);
                    }
                }
            } else {
                size_t got = 0;
                for (size_t s = 0; s < d.strips.size() && got < want; s++) {
                    size_t strip_want = std::min<size_t>((size_t)srb * rps, want - got);   /* rps <= h: no overflow */
                    HRESULT hr = decomp_chunk(d.strips, d.counts, s, raw.p + got, strip_want);
                    if (FAILED(hr)) return hr;
                    got += strip_want;   /* a short strip reads as zeros */
                }
                HRESULT hr = swap_and_unpredict(raw.p, want, f.w, f.h, srb, d.spp);
                if (FAILED(hr)) return hr;
            }
        }
        const wic_pf *pf = wic_pf_find(*f.fmt);
        uint64_t drb64 = ((uint64_t)pf->bpp * f.w + 7) / 8;
        if (drb64 > stride) return WINCODEC_ERR_BADIMAGE;
        UINT drb = (UINT)drb64;
        if (d.bps >= 8) {
            uint64_t need_srb = 0;
            if (__builtin_mul_overflow((uint64_t)f.w * (d.bps / 8), (uint64_t)d.spp, &need_srb) || need_srb > srb)
                return WINCODEC_ERR_BADIMAGE;
        }
        BYTE stack_out[4096];
        wic_buf dyn_out;
        BYTE *o = stack_out;
        if (drb > sizeof(stack_out)) {
            if (!dyn_out.alloc(drb)) return E_OUTOFMEMORY;
            o = dyn_out.p;
        }
        for (UINT y = 0; y < f.h; y++) {
            const BYTE *s = raw.p + (size_t)y * srb;
            if (d.photo == 2 && (d.bps == 1 || d.bps == 2 || d.bps == 4)) {
                auto sample_at = [&](uint64_t idx) -> BYTE {
                    if (d.bps == 1) return ((s[(size_t)(idx >> 3)] >> (7 - (idx & 7))) & 1) ? 255 : 0;
                    if (d.bps == 2) { UINT v = (s[(size_t)(idx >> 2)] >> (6 - 2 * (idx & 3))) & 3u; return (BYTE)(v * 0x55u); }
                    UINT nib = (s[(size_t)(idx >> 1)] >> ((idx & 1) ? 0 : 4)) & 0xf;
                    return (BYTE)(nib * 0x11u);
                };
                for (UINT x = 0; x < f.w; x++) {
                    uint64_t base = (uint64_t)x * d.spp;
                    if (d.spp == 3) {
                        o[(size_t)3 * x] = sample_at(base + 2);
                        o[(size_t)3 * x + 1] = sample_at(base + 1);
                        o[(size_t)3 * x + 2] = sample_at(base);
                    } else {
                        o[(size_t)4 * x] = sample_at(base + 2);
                        o[(size_t)4 * x + 1] = sample_at(base + 1);
                        o[(size_t)4 * x + 2] = sample_at(base);
                        o[(size_t)4 * x + 3] = sample_at(base + 3);
                    }
                }
            } else if (d.photo == 2 && d.bps == 8) {
                for (UINT x = 0; x < f.w; x++) {
                    const BYTE *q = s + (size_t)x * d.spp;
                    if (d.spp == 3) { o[(size_t)3 * x] = q[2]; o[(size_t)3 * x + 1] = q[1]; o[(size_t)3 * x + 2] = q[0]; }
                    else { o[(size_t)4 * x] = q[2]; o[(size_t)4 * x + 1] = q[1]; o[(size_t)4 * x + 2] = q[0]; o[(size_t)4 * x + 3] = q[3]; }
                }
            } else if (d.photo == 2 && d.bps == 16 && d.spp > 4) {
                for (UINT x = 0; x < f.w; x++) memcpy(o + (size_t)8 * x, s + (size_t)x * d.spp * 2, 8);
            } else if (d.photo == 2 && d.bps == 32 && d.spp > 4) {
                for (UINT x = 0; x < f.w; x++) memcpy(o + (size_t)16 * x, s + (size_t)x * d.spp * 4, 16);
            } else if (d.photo <= 1 && d.spp == 2) {
                for (UINT x = 0; x < f.w; x++) { BYTE g = d.photo == 0 ? (BYTE)~s[(size_t)2 * x] : s[(size_t)2 * x]; o[(size_t)4 * x] = o[(size_t)4 * x + 1] = o[(size_t)4 * x + 2] = g; o[(size_t)4 * x + 3] = s[(size_t)2 * x + 1]; }
            } else if (d.photo == 5 && d.spp > 4) {
                for (UINT x = 0; x < f.w; x++) memcpy(o + (size_t)4 * x, s + (size_t)x * d.spp, 4);
            } else {
                UINT cp = std::min(drb, srb);
                memcpy(o, s, cp);
                if (cp < drb) memset(o + cp, 0, drb - cp);
                if (d.photo == 0) {   /* WhiteIsZero */
                    if (d.bps == 32) for (UINT x = 0; x < f.w; x++) { float v; memcpy(&v, o + (size_t)4 * x, 4); v = 1.0f - v; memcpy(o + (size_t)4 * x, &v, 4); }
                    else if (d.bps == 16) for (UINT x = 0; x < f.w; x++) { uint16_t v; memcpy(&v, o + (size_t)2 * x, 2); v = (uint16_t)~v; memcpy(o + (size_t)2 * x, &v, 2); }
                    else for (UINT x = 0; x < drb; x++) o[x] = (BYTE)~o[x];
                }
            }
            if (!tt_probe_poke_copy(dst + (size_t)y * stride, o, drb)) return E_INVALIDARG;
        }
        return S_OK;
    }
    bool frame_meta(UINT i, std::vector<IWICMetadataReader_ *> &out) override
    {
        if (auto *r = wic_parse_ifd(data->p, data->n, ifds[i].off, le, GUID_MetadataFormatIfd)) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { r->Release(); return false; }
            out.push_back(r);
        }
        return true;
    }
    DWORD caps() override { return 2 | 4 | 8; }
};

/* ===================================================================== DDS */
enum { DXGI_R32G32B32A32_FLOAT = 2, DXGI_R16G16B16A16_FLOAT = 10, DXGI_R10G10B10A2_UNORM = 24, DXGI_R8G8B8A8_UNORM = 28,
       DXGI_R8G8B8A8_SRGB = 29, DXGI_R8_UNORM = 61, DXGI_A8_UNORM = 65, DXGI_BC1 = 71, DXGI_BC1_SRGB = 72, DXGI_BC2 = 74,
       DXGI_BC2_SRGB = 75, DXGI_BC3 = 77, DXGI_BC3_SRGB = 78, DXGI_B5G6R5 = 85, DXGI_B5G5R5A1 = 86, DXGI_B8G8R8A8 = 87,
       DXGI_B8G8R8X8 = 88, DXGI_B8G8R8A8_SRGB = 91, DXGI_B8G8R8X8_SRGB = 93, DXGI_FAKE_BGR24 = 0x10000 };

class DdsBackend final : public wic_decoder_backend {
public:
    UINT width = 0, height = 0, depth = 1, mips = 1, array = 1, faces = 1, dxgi = 0, dim = 1, alpha_mode = 0;
    UINT block_bytes = 0, block_w = 1;   /* block_w 4: BC formats */
    bool premul_src = false;
    size_t data_off = 0;
    struct Sub { UINT a, m, s; size_t off; UINT w, h; };
    std::vector<Sub> subs;
    static const GUID *wic_format(UINT f)
    {
        switch (f) {
        case DXGI_BC1: case DXGI_BC1_SRGB: case DXGI_BC2: case DXGI_BC2_SRGB: case DXGI_BC3: case DXGI_BC3_SRGB: return &GUID_WICPixelFormat32bppPBGRA;
        case DXGI_B8G8R8A8: case DXGI_B8G8R8A8_SRGB: return &GUID_WICPixelFormat32bppBGRA;
        case DXGI_B8G8R8X8: case DXGI_B8G8R8X8_SRGB: return &GUID_WICPixelFormat32bppBGR;
        case DXGI_R8G8B8A8_UNORM: case DXGI_R8G8B8A8_SRGB: return &GUID_WICPixelFormat32bppRGBA;
        case DXGI_B5G6R5: return &GUID_WICPixelFormat16bppBGR565;
        case DXGI_B5G5R5A1: return &GUID_WICPixelFormat16bppBGRA5551;
        case DXGI_R16G16B16A16_FLOAT: return &GUID_WICPixelFormat64bppRGBAHalf;
        case DXGI_R32G32B32A32_FLOAT: return &GUID_WICPixelFormat128bppRGBAFloat;
        case DXGI_R8_UNORM: return &GUID_WICPixelFormat8bppGray;
        case DXGI_A8_UNORM: return &GUID_WICPixelFormat8bppAlpha;
        case DXGI_R10G10B10A2_UNORM: return &GUID_WICPixelFormat32bppR10G10B10A2;
        case DXGI_FAKE_BGR24: return &GUID_WICPixelFormat24bppBGR;
        }
        return nullptr;
    }
    HRESULT parse() override
    {
        width = 0; height = 0; depth = 1; mips = 1; array = 1; faces = 1; dxgi = 0; dim = 1; alpha_mode = 0;
        block_bytes = 0; block_w = 1; premul_src = false; data_off = 0; subs.clear(); frames.clear();
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 4) return WINCODEC_ERR_STREAMREAD;
        if (memcmp(p, "DDS ", 4)) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        if (n < 128) return WINCODEC_ERR_STREAMREAD;
        if (le32(p + 4) != 124) return WINCODEC_ERR_BADHEADER;
        uint32_t flags = le32(p + 8);
        height = le32(p + 12); width = le32(p + 16);
        if (flags & 0x800000) depth = std::max<uint32_t>(1, le32(p + 24));
        if (flags & 0x20000) mips = std::max<uint32_t>(1, le32(p + 28));
        uint32_t pff = le32(p + 80), fourcc = le32(p + 84);
        uint32_t caps2 = le32(p + 112);
        data_off = 128;
        if (caps2 & 0x200) return WINCODEC_ERR_BADHEADER;   /* cubemaps unsupported by Win11 WIC DDS decoder */
        if (caps2 & 0x200000) dim = 2;
        auto cc = [](const char *s) { return (uint32_t)s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 24; };
        if (!(pff & 4)) return WINCODEC_ERR_BADHEADER;      /* uncompressed DDS unsupported by Win11 WIC DDS decoder */
        if (fourcc == cc("DXT1")) { dxgi = DXGI_BC1; premul_src = true; alpha_mode = 2; }
        else if (fourcc == cc("DXT2")) { dxgi = DXGI_BC2; premul_src = true; alpha_mode = 2; }
        else if (fourcc == cc("DXT3")) { dxgi = DXGI_BC2; alpha_mode = 0; }
        else if (fourcc == cc("DXT4")) { dxgi = DXGI_BC3; premul_src = true; alpha_mode = 2; }
        else if (fourcc == cc("DXT5")) { dxgi = DXGI_BC3; alpha_mode = 0; }
        else if (fourcc == cc("DX10")) {
            if (n < 148) return WINCODEC_ERR_STREAMREAD;
            dxgi = le32(p + 128);
            uint32_t rdim = le32(p + 132), misc = le32(p + 136);
            array = std::max<uint32_t>(1, le32(p + 140));
            alpha_mode = le32(p + 144) & 7;
            if (misc & 4) return WINCODEC_ERR_BADHEADER;    /* cubemaps unsupported */
            dim = rdim == 2 ? 0 : rdim == 4 ? 2 : 1;
            if (alpha_mode == 2) premul_src = true;
            data_off = 148;
        } else return WINCODEC_ERR_BADHEADER;
        bool is_bc = dxgi == DXGI_BC1 || dxgi == DXGI_BC1_SRGB || (dxgi >= DXGI_BC2 && dxgi <= DXGI_BC3_SRGB);
        if (!is_bc || !width || !height) return WINCODEC_ERR_BADHEADER;
        const GUID *fmt = alpha_mode == 2 ? &GUID_WICPixelFormat32bppPBGRA : &GUID_WICPixelFormat32bppBGRA;
        if (dxgi == DXGI_BC1 || dxgi == DXGI_BC1_SRGB) { block_bytes = 8; block_w = 4; }
        else if (dxgi >= DXGI_BC2 && dxgi <= DXGI_BC3_SRGB) { block_bytes = 16; block_w = 4; }
        else block_bytes = wic_pf_find(*fmt)->bpp / 8;
        /* every subresource must lie inside the file: checked per subresource with overflow-checked
         * sizes, which also bounds the number of frames by the file size */
        uint64_t off = data_off;
        for (uint64_t a = 0; a < (uint64_t)array * faces; a++)
            for (UINT m = 0; m < mips; m++) {
                UINT w = m < 32 ? std::max(1u, width >> m) : 1, h = m < 32 ? std::max(1u, height >> m) : 1, dd = m < 32 ? std::max(1u, depth >> m) : 1;
                uint64_t sz;   /* block counts in 64 bits: a width near 4 Gi wrapped to 0 blocks, empty subresources without end (bug) */
                if (__builtin_mul_overflow((((uint64_t)w + block_w - 1) / block_w) * (((uint64_t)h + block_w - 1) / block_w), (uint64_t)block_bytes, &sz))
                    return WINCODEC_ERR_BADIMAGE;
                for (UINT s = 0; s < dd; s++) {
                    if (sz > n - off) return WINCODEC_ERR_BADIMAGE;
                    if (!tt::try_vec_grow(subs, subs.size() + 1) || !tt::try_vec_grow(frames, frames.size() + 1))
                        return E_OUTOFMEMORY;
                    Sub sb = { (UINT)a, m, s, (size_t)off, w, h };
                    subs.push_back(sb);
                    wic_frame_info f; f.w = w; f.h = h; f.fmt = fmt; f.off = (size_t)off; f.len = (size_t)sz;
                    frames.push_back(std::move(f));
                    off += sz;
                }
            }
        return S_OK;
    }
    static void rgb565(uint16_t c, BYTE *o) { o[2] = (BYTE)(((c >> 11) & 31) * 255 / 31); o[1] = (BYTE)(((c >> 5) & 63) * 255 / 63); o[0] = (BYTE)((c & 31) * 255 / 31); }
    void bc_color(const BYTE *b, BYTE out[16][4], bool bc1) const
    {
        uint16_t c0 = le16(b), c1 = le16(b + 2);
        BYTE pal[4][4] = {};
        rgb565(c0, pal[0]); rgb565(c1, pal[1]);
        pal[0][3] = pal[1][3] = 255;
        if (c0 > c1 || !bc1) {
            for (int k = 0; k < 3; k++) { pal[2][k] = (BYTE)((2 * pal[0][k] + pal[1][k] + 1) / 3); pal[3][k] = (BYTE)((pal[0][k] + 2 * pal[1][k] + 1) / 3); }
            pal[2][3] = pal[3][3] = 255;
        } else {
            for (int k = 0; k < 3; k++) pal[2][k] = (BYTE)((pal[0][k] + pal[1][k]) / 2);
            pal[2][3] = 255;   /* pal[3] stays transparent black */
        }
        uint32_t idx = le32(b + 4);
        for (int i = 0; i < 16; i++) memcpy(out[i], pal[(idx >> (2 * i)) & 3], 4);
    }
    HRESULT decode(UINT i, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[i];
        const BYTE *p = data->p + f.off;
        if (block_w == 1) {
            UINT rb = f.w * block_bytes;
            for (UINT y = 0; y < f.h; y++)
                if (!tt_probe_poke_copy(dst + (size_t)y * stride, p + (size_t)y * rb, rb))
                    return E_INVALIDARG;
            return S_OK;
        }
        UINT bw = (f.w + 3) / 4, bh = (f.h + 3) / 4;
        size_t row_bytes = 0, strip_bytes = 0;
        wic_buf strip;
        if (!wic_alloc_size(f.w, 1, 4, &row_bytes) || !wic_alloc_size(f.w, 4, 4, &strip_bytes) || !strip.alloc(strip_bytes))
            return E_OUTOFMEMORY;
        bool bc1 = block_bytes == 8, bc2 = dxgi == DXGI_BC2 || dxgi == DXGI_BC2_SRGB;
        for (UINT by = 0; by < bh; by++) {
            for (UINT bx = 0; bx < bw; bx++) {
                const BYTE *b = p + ((size_t)by * bw + bx) * block_bytes;
                BYTE px[16][4];
                bc_color(bc1 ? b : b + 8, px, bc1);
                if (bc2) for (int k = 0; k < 16; k++) { BYTE a = (b[k / 2] >> (4 * (k & 1))) & 15; px[k][3] = (BYTE)(a * 17); }
                else if (!bc1) {
                    BYTE a0 = b[0], a1 = b[1], ap[8];
                    ap[0] = a0; ap[1] = a1;
                    if (a0 > a1) for (int k = 1; k < 7; k++) ap[k + 1] = (BYTE)(((7 - k) * a0 + k * a1 + 3) / 7);
                    else { for (int k = 1; k < 5; k++) ap[k + 1] = (BYTE)(((5 - k) * a0 + k * a1 + 2) / 5); ap[6] = 0; ap[7] = 255; }
                    uint64_t bits = 0; for (int k = 0; k < 6; k++) bits |= (uint64_t)b[2 + k] << (8 * k);
                    for (int k = 0; k < 16; k++) px[k][3] = ap[(bits >> (3 * k)) & 7];
                }
                for (int k = 0; k < 16; k++) {
                    UINT x = bx * 4 + (k & 3), ry = (UINT)(k / 4), y = by * 4 + ry;
                    if (x >= f.w || y >= f.h) continue;
                    BYTE *o = strip.p + (size_t)ry * row_bytes + 4 * x;
                    BYTE a = px[k][3];
                    if (*f.fmt == GUID_WICPixelFormat32bppBGRA || premul_src || a == 255) { o[0] = px[k][0]; o[1] = px[k][1]; o[2] = px[k][2]; }
                    else { o[0] = (BYTE)div255(px[k][0] * a); o[1] = (BYTE)div255(px[k][1] * a); o[2] = (BYTE)div255(px[k][2] * a); }
                    o[3] = a;
                }
            }
            UINT rows = std::min<UINT>(4, f.h - by * 4);
            for (UINT ry = 0; ry < rows; ry++)
                if (!tt_probe_poke_copy(dst + (size_t)(by * 4 + ry) * stride, strip.p + (size_t)ry * row_bytes, row_bytes))
                    return E_INVALIDARG;
        }
        return S_OK;
    }
    bool is_dds() override { return true; }
    bool decoder_meta(std::vector<IWICMetadataReader_ *> &) override { return true; }
    HRESULT dds_params(WICDdsParameters *p) override
    {
        if (!p) return E_INVALIDARG;
        WICDdsParameters out{};
        out.Width = width; out.Height = height; out.Depth = depth; out.MipLevels = mips; out.ArraySize = array;
        out.DxgiFormat = dxgi == DXGI_FAKE_BGR24 ? 0 : dxgi; out.Dimension = dim; out.AlphaMode = alpha_mode;
        return tt_probe_poke_copy(p, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
    }
    HRESULT dds_index(UINT a, UINT m, UINT s, UINT *idx) override
    {
        if (!idx) return E_INVALIDARG;
        for (size_t k = 0; k < subs.size(); k++) if (subs[k].a == a && subs[k].m == m && subs[k].s == s) {
            UINT v = (UINT)k;
            return tt_probe_poke_copy(idx, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
        }
        return E_INVALIDARG;
    }
    HRESULT dds_format(UINT i, WICDdsFormatInfo *info, UINT *bw, UINT *bh) override
    {
        if (!info || !bw || !bh || i >= frames.size()) return E_INVALIDARG;
        if (!tt_mem_writable(info, sizeof(*info)) || !tt_mem_writable(bw, sizeof(*bw)) || !tt_mem_writable(bh, sizeof(*bh)))
            return E_INVALIDARG;
        WICDdsFormatInfo out{};
        out.DxgiFormat = dxgi == DXGI_FAKE_BGR24 ? 0 : dxgi; out.BytesPerBlock = block_bytes; out.BlockWidth = out.BlockHeight = block_w;
        UINT w = (frames[i].w + block_w - 1) / block_w, h = (frames[i].h + block_w - 1) / block_w;
        if (!tt_probe_poke_copy(info, &out, sizeof(out)) ||
            !tt_probe_poke_copy(bw, &w, sizeof(w)) ||
            !tt_probe_poke_copy(bh, &h, sizeof(h)))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT dds_blocks(UINT i, const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        if (i >= frames.size()) return E_INVALIDARG;
        WICRect local_rc{};
        if (rc) {
            if (!tt_probe_peek_copy(&local_rc, rc, sizeof(local_rc))) return E_INVALIDARG;
            if (local_rc.X < 0 || local_rc.Y < 0 || local_rc.Width <= 0 || local_rc.Height <= 0) return E_INVALIDARG;
        }
        WICDdsFormatInfo info; UINT bw, bh;
        dds_format(i, &info, &bw, &bh);
        const wic_frame_info &f = frames[i];
        HRESULT hr = wic_copy_rect(data->p + f.off, bw * block_bytes, bw, bh, block_bytes * 8, rc ? &local_rc : nullptr, stride, size, buf);
        return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? E_INVALIDARG : hr;
    }
};
}

wic_decoder_backend *wic_new_gif_backend() { return new (std::nothrow) GifBackend(); }
wic_decoder_backend *wic_new_ico_backend() { return new (std::nothrow) IcoBackend(); }
wic_decoder_backend *wic_new_tiff_backend() { return new (std::nothrow) TiffBackend(); }
wic_decoder_backend *wic_new_dds_backend() { return new (std::nothrow) DdsBackend(); }
