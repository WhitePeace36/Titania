/* The WIC decoders Titania implements (src/wic_codecs.cpp PNG and BMP, src/wic_formats.cpp GIF, ICO,
 * TIFF and DDS), called at their backends as the frame objects do. Byte 0 picks the codec; the rest is
 * the file. Every frame (up to 16) decodes into a buffer of exactly its size (decode), and in a band
 * (decode_rows) where the codec has one; metadata readers are read item by item; DDS blocks are copied.
 * Frames larger than 64 MiB are skipped (the runtime takes the band path for those). */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "../../src/wic_codecs.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

static void read_meta(std::vector<IWICMetadataReader_ *> &rs)
{
    for (IWICMetadataReader_ *r : rs) {
        UINT n = 0;
        if (SUCCEEDED(r->GetCount(&n)))
            for (UINT i = 0; i < n && i < 256; i++) {
                PROPVARIANT s, id, v;
                memset(&s, 0, sizeof s); memset(&id, 0, sizeof id); memset(&v, 0, sizeof v);
                if (SUCCEEDED(r->GetValueByIndex(i, &s, &id, &v))) { wic_pv_clear(&s); wic_pv_clear(&id); wic_pv_clear(&v); }
            }
        r->Release();
    }
    rs.clear();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    uint8_t sel = data[0] % 8;
    auto bytes = std::make_shared<wic_bytes>();
    bytes->own.assign(data + 1, data + size);
    bytes->p = bytes->own.data(); bytes->n = bytes->own.size();
    if (sel == 7) {
        /* a PNG whose header claims gigabytes is decoded in full (as by Windows): beyond the fuzzer's memory */
        const uint8_t *q = bytes->p;
        auto be32 = [](const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; };
        if (bytes->n >= 24 && (uint64_t)be32(q + 16) * be32(q + 20) > (16u << 20)) return 0;
        wic_buf out; UINT w = 0, h = 0;
        if (SUCCEEDED(wic_png_to_bgra(bytes->p, bytes->n, out, w, h)) && (uint64_t)w * h * 4 > out.n) abort();
        return 0;
    }
    wic_decoder_backend *be = sel == 0 ? new PngBackend() : sel == 1 ? new BmpBackend() : sel == 2 ? wic_new_gif_backend() : sel == 3 ? wic_new_ico_backend()
                            : sel == 4 ? wic_new_tiff_backend() : sel == 5 ? wic_new_dds_backend() : wic_new_dib_backend();
    be->data = bytes;
    if (SUCCEEDED(be->parse())) {
        std::vector<IWICMetadataReader_ *> rs;
        if (be->decoder_meta(rs)) read_meta(rs);
        std::vector<WICColor> pal;
        be->global_palette(pal);
        if (be->is_dds()) {
            WICDdsParameters p;
            be->dds_params(&p);
            UINT idx;
            be->dds_index(0, 0, 0, &idx);
            be->dds_index(p.ArraySize, p.MipLevels, p.Depth, &idx);
        }
        for (UINT i = 0; i < be->frames.size() && i < 16; i++) {
            const wic_frame_info &f = be->frames[i];
            const wic_pf *pf = f.fmt ? wic_pf_find(*f.fmt) : nullptr;
            if (!pf) abort();   /* parse must give every frame a known format */
            std::vector<BYTE> icc;
            be->icc_profile(i, icc);
            if (be->frame_meta(i, rs)) read_meta(rs);
            uint64_t stride = ((uint64_t)pf->bpp * f.w + 31) / 32 * 4, total = stride * f.h;
            if (!f.w || !f.h || total > (64u << 20)) continue;
            BYTE *dst = (BYTE *)malloc((size_t)total);
            be->decode(i, dst, (UINT)stride);
            if (f.h > 2) {
                UINT rows = f.h / 2;
                BYTE *band = (BYTE *)malloc((size_t)(stride * rows));
                be->decode_rows(i, 1, rows, band, (UINT)stride);
                free(band);
            }
            free(dst);
            if (be->is_dds()) {
                WICDdsFormatInfo fi; UINT bw = 0, bh = 0;
                if (SUCCEEDED(be->dds_format(i, &fi, &bw, &bh)) && fi.BytesPerBlock && bw && bh) {
                    uint64_t bstride = (uint64_t)bw * fi.BytesPerBlock, bsize = bstride * bh;
                    if (bsize <= (64u << 20)) {
                        BYTE *b = (BYTE *)malloc((size_t)bsize ? (size_t)bsize : 1);
                        be->dds_blocks(i, nullptr, (UINT)bstride, (UINT)bsize, b);
                        WICRect rc = { 1, 1, (INT)f.w - 1, (INT)f.h - 1 };
                        be->dds_blocks(i, &rc, (UINT)bstride, (UINT)bsize, b);
                        free(b);
                    }
                }
            }
        }
    }
    delete be;
    return 0;
}
