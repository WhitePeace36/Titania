/* ICC color profile parser & color transform engine (src/mscms.cpp): OpenColorProfileW on
 * PROFILE_MEMBUFFER, header/tag enumeration & reads, TRC/matrix model extraction, transform
 * creation + TranslateColors/TranslateBitmapBits, and tag rebuild. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "mscms.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    std::vector<BYTE> copy(in.p, in.p + in.n);

    PROFILE_ prof{};
    prof.dwType = PROFILE_MEMBUFFER_;
    prof.pProfileData = copy.empty() ? nullptr : copy.data();
    prof.cbDataSize = (DWORD)copy.size();

    HANDLE h = tt_OpenColorProfileW(&prof, PROFILE_READWRITE_, 0, 3 /* OPEN_EXISTING */);
    if (!h) return 0;

    BOOL valid = FALSE;
    tt_IsColorProfileValid(h, &valid);

    PROFILEHEADER_ hdr{};
    tt_GetColorProfileHeader(h, &hdr);

    DWORD count = 0;
    if (tt_GetCountColorProfileElements(h, &count)) {
        DWORD lim = count > 64 ? 64 : count;
        for (DWORD i = 1; i <= lim; i++) {
            DWORD tag = 0;
            if (!tt_GetColorProfileElementTag(h, i, &tag)) continue;
            BOOL present = FALSE;
            tt_IsColorProfileTagPresent(h, tag, &present);
            DWORD need = 0;
            BOOL is_ref = FALSE;
            tt_GetColorProfileElement(h, tag, 0, &need, nullptr, &is_ref);
            if (need && need <= 65536) {
                std::vector<BYTE> ebuf(need);
                DWORD sz = need;
                tt_GetColorProfileElement(h, tag, 0, &sz, ebuf.data(), &is_ref);
            }
        }
    }

    /* Exercise color model extraction and pixel/color transforms against a reference sRGB profile */
    std::vector<BYTE> srgb = build_srgb_icc_profile();
    PROFILE_ srgb_prof{ PROFILE_MEMBUFFER_, srgb.data(), (DWORD)srgb.size() };
    HANDLE hs = tt_OpenColorProfileW(&srgb_prof, PROFILE_READ_, 0, 3 /* OPEN_EXISTING */);
    if (hs) {
        HANDLE hs_pair[2] = { (sel & 1) ? h : hs, (sel & 1) ? hs : h };
        DWORD intents[2] = { (DWORD)(sel & 3), (DWORD)((sel >> 2) & 3) };
        HANDLE xf = tt_CreateMultiProfileTransform(hs_pair, 2, intents, 2, 0, 0);
        if (xf) {
            COLOR_ cin[4]{}, cout[4]{};
            for (int i = 0; i < 4; i++) {
                cin[i].rgb.red = (WORD)(i * 21845);
                cin[i].rgb.green = (WORD)(65535 - i * 16384);
                cin[i].rgb.blue = (WORD)(i * 10000);
            }
            static const DWORD ctypes[] = { COLOR_RGB_, COLOR_GRAY_, COLOR_XYZ_, COLOR_Lab_, COLOR_CMYK_ };
            DWORD ct_in = ctypes[(sel >> 4) % 5];
            DWORD ct_out = ctypes[(sel >> 1) % 5];
            tt_TranslateColors(xf, cin, 4, ct_in, cout, ct_out);

            BYTE src_px[64]{}, dst_px[64]{};
            for (int i = 0; i < 64; i++) src_px[i] = (BYTE)(i * 7);
            static const DWORD bm_fmts[] = {
                BM_x555RGB_, BM_565RGB_, BM_RGBTRIPLETS_, BM_BGRTRIPLETS_, BM_xRGBQUADS_,
                BM_10b_RGB_, BM_16b_RGB_, BM_xBGRQUADS_, BM_CMYKQUADS_, BM_XYZTRIPLETS_,
                BM_LabTRIPLETS_, BM_GRAY_, BM_16b_GRAY_
            };
            DWORD bf_in = bm_fmts[(sel >> 1) % 13];
            DWORD bf_out = bm_fmts[(sel >> 4) % 13];
            tt_TranslateBitmapBits(xf, src_px, bf_in, 2, 2, 0, dst_px, bf_out, 0, nullptr, 0);
            tt_DeleteColorTransform(xf);
        }
        tt_CloseColorProfile(hs);
    }

    /* Exercise tag mutation / profile rebuild */
    if (sel & 0x80) {
        BYTE dummy[20] = { 'X','Y','Z',' ', 0,0,0,0, 0,0,0x40,0, 0,0,0x20,0, 0,0,0x10,0 };
        DWORD dsz = sizeof dummy;
        tt_SetColorProfileElement(h, TAG_rXYZ, 0, &dsz, dummy);
    }

    tt_CloseColorProfile(h);
    return 0;
}
