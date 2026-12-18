/* MSACM audio codec & WAVEFORMATEX parser (src/msacm.cpp): exercises tt_acm::parse,
 * G.711 A-law/u-law, IMA-ADPCM decode/encode, MS-ADPCM decode, and full acmStreamOpen /
 * acmStreamSize / acmStreamPrepareHeader / acmStreamConvert / acmStreamClose pipelines. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "msacm.cpp"
#include <stdlib.h>

namespace {
WINAPI SIZE_T fake_VirtualQuery(const void *addr, MBI_ *mbi, SIZE_T len)
{
    if (!addr || !mbi || len < sizeof(MBI_)) return 0;
    mbi->BaseAddress = (void *)addr;
    mbi->AllocationBase = (void *)addr;
    mbi->AllocationProtect = 0x04;
    mbi->RegionSize = 16u * 1024u * 1024u;
    mbi->State = 0x1000;   /* MEM_COMMIT */
    mbi->Protect = 0x04;   /* PAGE_READWRITE */
    mbi->Type = 0x20000;
    return sizeof(MBI_);
}
} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "kernel32") && !strcmp(fn, "VirtualQuery")) return (void *)fake_VirtualQuery;
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    /* 1. Direct tt_acm::parse on fuzz bytes (padded to max MS-ADPCM WFX header so valid
     *    callers have at least cbSize bytes; also test exact-sized PCM/ALAW/MULAW/IMA/MSADPCM) */
    uint8_t wfx_buf[18 + 4 + 4 * 32] = {};
    size_t hdr_take = in.n < sizeof(wfx_buf) ? in.n : sizeof(wfx_buf);
    if (hdr_take) memcpy(wfx_buf, in.p, hdr_take);
    Format f;
    if (parse(wfx_buf, &f)) {
        const uint8_t *payload = in.p + (in.n > 64 ? 64 : 0);
        size_t plen = in.n > 64 ? in.n - 64 : in.n;
        std::vector<uint8_t> exact_in(payload, payload + plen);
        size_t max_frames = 0;
        if (f.tag == TAG_ALAW || f.tag == TAG_MULAW)
            max_frames = f.align ? (plen / f.align) + 2 : 0;
        else if (f.tag == TAG_IMA || f.tag == TAG_MSADPCM)
            max_frames = (size_t)f.spb + 16;
        if (max_frames > 0 && max_frames <= 65536 && f.channels <= 2) {
            std::vector<int16_t> out(max_frames * f.channels, 0);
            decode(f, exact_in.data(), (DWORD)exact_in.size(), out.data());
            if (f.tag == TAG_IMA && f.spb >= 1 && f.spb <= 4096 && f.align <= 4096) {
                std::vector<BYTE> enc(f.align, 0);
                int pred[2] = {}, idx[2] = { 0, 0 };
                ima_encode(f, out.data(), enc.data(), pred, idx);
            }
        }
    }

    /* 2. Structured codec streams via acmStreamOpen -> acmStreamConvert -> acmStreamClose */
    uint8_t kind = mode & 7;
    uint16_t ch = (mode & 8) ? 2 : 1;
    uint32_t rate = (mode & 16) ? 44100 : 8000;
    uint8_t src_wfx[18 + 4 + 4 * 7] = {};
    uint8_t dst_wfx[18 + 4 + 4 * 7] = {};

    auto make_pcm = [&](uint8_t *b, uint16_t c, uint32_t r, uint16_t bits) {
        WFX w{};
        w.tag = TAG_PCM; w.ch = c; w.rate = r; w.bits = bits;
        w.align = (WORD)(c * (bits / 8)); w.avg = r * w.align; w.cb = 0;
        memcpy(b, &w, sizeof w);
    };
    auto make_g711 = [&](uint8_t *b, WORD tag, uint16_t c, uint32_t r) {
        WFX w{};
        w.tag = tag; w.ch = c; w.rate = r; w.bits = 8;
        w.align = c; w.avg = r * c; w.cb = 0;
        memcpy(b, &w, sizeof w);
    };
    auto make_ima = [&](uint8_t *b, uint16_t c, uint32_t r) {
        WORD align = (WORD)(c * (in.byte() % 8 + 2) * 4);
        WORD spb = (WORD)((align - 4 * c) * 8 / (4 * c) + 1);
        WFX w{};
        w.tag = TAG_IMA; w.ch = c; w.rate = r; w.bits = 4;
        w.align = align; w.avg = r * align / spb; w.cb = 2;
        memcpy(b, &w, sizeof w);
        memcpy(b + 18, &spb, 2);
    };
    auto make_msadpcm = [&](uint8_t *b, uint16_t c, uint32_t r) {
        static const int16_t def_coef[14] = { 256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232 };
        WORD align = (WORD)(c * 7 + c * ((in.byte() % 32) + 1));
        WORD spb = (WORD)((align - 7 * c) * 2 / c + 2);
        WORD ncoef = 7;
        WFX w{};
        w.tag = TAG_MSADPCM; w.ch = c; w.rate = r; w.bits = 4;
        w.align = align; w.avg = r * align / spb; w.cb = 4 + 4 * ncoef;
        memcpy(b, &w, sizeof w);
        memcpy(b + 18, &spb, 2);
        memcpy(b + 20, &ncoef, 2);
        memcpy(b + 22, def_coef, sizeof def_coef);
    };

    switch (kind) {
    case 0: make_ima(src_wfx, ch, rate); make_pcm(dst_wfx, ch, rate, 16); break;
    case 1: make_msadpcm(src_wfx, ch, rate); make_pcm(dst_wfx, ch, rate, 16); break;
    case 2: make_pcm(src_wfx, ch, rate, 16); make_ima(dst_wfx, ch, rate); break;
    case 3: make_g711(src_wfx, TAG_ALAW, ch, rate); make_pcm(dst_wfx, ch, rate, 16); break;
    case 4: make_g711(src_wfx, TAG_MULAW, ch, rate); make_pcm(dst_wfx, ch, rate, 16); break;
    case 5: make_g711(src_wfx, TAG_ALAW, ch, rate); make_g711(dst_wfx, TAG_MULAW, ch, rate); break;
    case 6: make_pcm(src_wfx, ch, rate, (mode & 32) ? 8 : 16); make_pcm(dst_wfx, (mode & 64) ? 2 : 1, (mode & 128) ? 22050 : 11025, (mode & 32) ? 16 : 8); break;
    default: make_pcm(src_wfx, ch, rate, 16); make_g711(dst_wfx, TAG_ALAW, ch, rate); break;
    }

    HANDLE st = nullptr;
    if (tt_acmStreamOpen(&st, nullptr, src_wfx, dst_wfx, nullptr, 0, 0, 0) == 0 && st) {
        std::vector<BYTE> src_buf(in.p, in.p + in.n);
        DWORD dst_sz = 0;
        if (tt_acmStreamSize(st, (DWORD)src_buf.size(), &dst_sz, 0) == 0 && dst_sz > 0 && dst_sz <= 1048576) {
            std::vector<BYTE> dst_buf(dst_sz, 0);
            ACMSTREAMHEADER_ hdr{};
            hdr.cbStruct = sizeof hdr;
            hdr.pbSrc = src_buf.data();
            hdr.cbSrcLength = (DWORD)src_buf.size();
            hdr.pbDst = dst_buf.data();
            hdr.cbDstLength = dst_sz;
            if (tt_acmStreamPrepareHeader(st, &hdr, 0) == 0) {
                DWORD cflags = (mode & 32) ? (CONVERT_START | CONVERT_END) : CONVERT_BLOCKALIGN;
                tt_acmStreamConvert(st, &hdr, cflags);
                tt_acmStreamUnprepareHeader(st, &hdr, 0);
            }
        }
        tt_acmStreamClose(st, 0);
    }
    return 0;
}
