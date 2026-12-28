/* VFW video codecs (src/vfw_codecs.cpp): exercises msrle32 (RLE8, RLE4, BI_RGB decode &
 * RLE8 encode) and iyuv_32 (IYUV/I420/YV12 <-> RGB24/RGB32) via DriverProc ICM_DECOMPRESS /
 * ICM_COMPRESS / ICM_DECOMPRESS_GET_FORMAT / ICM_COMPRESS_GET_FORMAT with exact-sized heap
 * buffers so ASan catches any 1-byte read/write overrun. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "vfw_codecs.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    uint32_t w = (in.byte() % 64) + 1;
    uint32_t h = (in.byte() % 64) + 1;
    if (in.n > 65536) in.n = 65536;

    /* 1. Direct rle8_decode / rle4_decode / rle8_encode on exact-sized buffers */
    std::vector<uint8_t> src(in.p, in.p + in.n);
    {
        size_t stride8 = (w + 3u) & ~(size_t)3u;
        std::vector<uint8_t> dst8(stride8 * h, 0);
        rle8_decode(src.data(), src.size(), dst8.data(), w, h, stride8);

        size_t stride4 = (((w + 1u) / 2u) + 3u) & ~(size_t)3u;
        std::vector<uint8_t> dst4(stride4 * h, 0);
        rle4_decode(src.data(), src.size(), dst4.data(), w, h, stride4);

        std::vector<uint8_t> enc(std::max<size_t>(16, (size_t)w * h * 2 + h * 2 + 4), 0);
        size_t elen = rle8_encode(dst8.data(), w, h, stride8, enc.data(), enc.size());
        if (elen) {
            std::vector<uint8_t> rt(stride8 * h, 0);
            rle8_decode(enc.data(), elen, rt.data(), w, h, stride8);
        }
    }

    /* 2. msrle32 DriverProc with fuzzed BITMAPINFOHEADER + exact-sized input/output */
    if ((mode & 3) == 0 && src.size() >= sizeof(BITMAPINFOHEADER_)) {
        struct FullBih { BITMAPINFOHEADER_ bi; BYTE extra[124 + 1024]; };
        FullBih in_bi{}, fmt_out{};
        memcpy(&in_bi.bi, src.data(), sizeof in_bi.bi);
        /* Cap dimensions to keep fuzzing fast while still exercising bad headers via query */
        tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_DECOMPRESS_QUERY_, (LPARAM)&in_bi.bi, 0);
        tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_DECOMPRESS_GET_FORMAT_, (LPARAM)&in_bi.bi, (LPARAM)&fmt_out.bi);
        /* In-place query (lp1 == lp2) must not trigger memcpy-param-overlap */
        tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_DECOMPRESS_GET_FORMAT_, (LPARAM)&fmt_out.bi, (LPARAM)&fmt_out.bi);
        /* Exact-sized 4-bit BITMAPINFO (40 + 16*4) with fuzzed biClrUsed must not overrun */
        if (in_bi.bi.biBitCount == 4 && in_bi.bi.biSize == sizeof(BITMAPINFOHEADER_)) {
            std::vector<uint8_t> exact4_in(sizeof(BITMAPINFOHEADER_) + 16 * 4, 0);
            std::vector<uint8_t> exact4_out(sizeof(BITMAPINFOHEADER_) + 16 * 4, 0);
            memcpy(exact4_in.data(), &in_bi.bi, sizeof(BITMAPINFOHEADER_));
            tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_DECOMPRESS_GET_FORMAT_, (LPARAM)exact4_in.data(), (LPARAM)exact4_out.data());
        }
        tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_COMPRESS_QUERY_, (LPARAM)&in_bi.bi, 0);
        tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_COMPRESS_GET_SIZE_, (LPARAM)&in_bi.bi, 0);

        BITMAPINFOHEADER_ bi_in{}, bi_out{};
        bi_in.biSize = sizeof bi_in; bi_in.biWidth = (LONG)w; bi_in.biHeight = (mode & 4) ? -(LONG)h : (LONG)h;
        bi_in.biPlanes = 1;
        bi_in.biBitCount = (mode & 8) ? 4 : 8;
        bi_in.biCompression = (mode & 16) ? BI_RLE4_ : (mode & 32) ? BI_RGB_ : BI_RLE8_;
        bi_in.biSizeImage = (DWORD)src.size();

        bi_out = bi_in;
        bi_out.biCompression = BI_RGB_;
        size_t dst_bytes = 0;
        if (dib_image_bytes(bi_out, &dst_bytes) && dst_bytes > 0 && dst_bytes <= 262144) {
            std::vector<uint8_t> dst(dst_bytes, 0);
            ICDECOMPRESS_ icd{};
            icd.lpbiInput = &bi_in; icd.lpInput = src.data();
            icd.lpbiOutput = &bi_out; icd.lpOutput = dst.data();
            tt_msrle32_DriverProc(0x524C4501, nullptr, ICM_DECOMPRESS_, (LPARAM)&icd, sizeof icd);
        }
    }

    /* 3. iyuv_32 DriverProc (IYUV / I420 / YV12 <-> RGB24 / RGB32) */
    if ((mode & 3) == 1) {
        uint32_t ew = (w + 1u) & ~1u, eh = (h + 1u) & ~1u;
        DWORD fccs[3] = { FCC_IYUV_, FCC_I420_, FCC_YV12_ };
        BITMAPINFOHEADER_ bi_in{}, bi_out{};
        bi_in.biSize = sizeof bi_in; bi_in.biWidth = (LONG)ew; bi_in.biHeight = (mode & 4) ? -(LONG)eh : (LONG)eh;
        bi_in.biPlanes = 1; bi_in.biBitCount = 12;
        bi_in.biCompression = fccs[(mode >> 4) % 3];
        uint64_t need = ((uint64_t)ew * eh * 3ull) / 2ull;
        bi_in.biSizeImage = (DWORD)need;

        bi_out.biSize = sizeof bi_out; bi_out.biWidth = (LONG)ew; bi_out.biHeight = (mode & 8) ? -(LONG)eh : (LONG)eh;
        bi_out.biPlanes = 1; bi_out.biBitCount = (mode & 16) ? 32 : 24;
        bi_out.biCompression = BI_RGB_;

        size_t rgb_bytes = 0;
        if (need <= 65536 && dib_image_bytes(bi_out, &rgb_bytes) && rgb_bytes <= 262144) {
            std::vector<uint8_t> yuv((size_t)need, 0);
            if (!src.empty()) memcpy(yuv.data(), src.data(), std::min(src.size(), yuv.size()));
            std::vector<uint8_t> rgb(rgb_bytes, 0);

            DWORD_PTR id = (DWORD_PTR)tt_iyuv32_DriverProc(0, nullptr, DRV_OPEN_, 0, 0);
            if (id) {
                ICDECOMPRESS_ icd{};
                icd.lpbiInput = &bi_in; icd.lpInput = yuv.data();
                icd.lpbiOutput = &bi_out; icd.lpOutput = rgb.data();
                if (tt_iyuv32_DriverProc(id, nullptr, ICM_DECOMPRESS_BEGIN_, (LPARAM)&bi_in, (LPARAM)&bi_out) == ICERR_OK_) {
                    tt_iyuv32_DriverProc(id, nullptr, ICM_DECOMPRESS_, (LPARAM)&icd, sizeof icd);
                    tt_iyuv32_DriverProc(id, nullptr, ICM_DECOMPRESS_END_, 0, 0);
                }

                std::vector<uint8_t> yuv2((size_t)need, 0);
                DWORD fl = 0, ck = 0;
                ICCOMPRESS_ icc{};
                icc.lpbiInput = &bi_out; icc.lpInput = rgb.data();
                icc.lpbiOutput = &bi_in; icc.lpOutput = yuv2.data();
                icc.lpdwFlags = &fl; icc.lpckid = &ck;
                tt_iyuv32_DriverProc(id, nullptr, ICM_COMPRESS_, (LPARAM)&icc, sizeof icc);
                tt_iyuv32_DriverProc(id, nullptr, DRV_CLOSE_, 0, 0);
            }
        }
    }
    return 0;
}
