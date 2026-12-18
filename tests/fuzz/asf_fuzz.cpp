/* ASF media container parser (src/mf_ext_asf.cpp): exercises ContentInfo::parse_header
 * (ASF Header Object, File/Stream Properties, Header Extension), parse_packet (single &
 * multiple payloads, compressed payloads, error correction), and AsfIndexer::SetIndexStatus. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "mf_ext_asf.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 131072) in.n = 131072;
    std::vector<uint8_t> copy(in.p, in.p + in.n);

    /* 1. ASF Data Packet parser */
    {
        std::vector<Payload> pls;
        uint32_t send_ms = 0;
        parse_packet(copy.data(), copy.size(), &pls, &send_ms);
    }

    /* 2. ASF Header Object parser + AsfSplitter ParseData/GetNextSample via IMFASFContentInfo */
    if ((mode & 1) == 0 && !copy.empty()) {
        ContentInfo *ci = new (std::nothrow) ContentInfo;
        if (ci) {
            if (ci->parse_header(copy.data(), copy.size()) >= 0) {
                std::vector<uint8_t> rebuilt;
                ci->build_header(&rebuilt);

                IMFASFSplitter_ *sp = nullptr;
                if (tt_MFCreateASFSplitter(&sp) >= 0 && sp) {
                    if (sp->Initialize(ci) >= 0 && copy.size() > 30) {
                        IMFMediaBuffer_ *mb = nullptr;
                        typedef HRESULT (WINAPI *cmb_t)(DWORD, IMFMediaBuffer_ **);
                        auto cmb = (cmb_t)tt_builtin_lookup("mfplat", "MFCreateMemoryBuffer");
                        if (cmb && cmb((DWORD)copy.size(), &mb) >= 0 && mb) {
                            BYTE *p = nullptr;
                            if (mb->Lock(&p, nullptr, nullptr) >= 0 && p) {
                                memcpy(p, copy.data(), copy.size());
                                mb->Unlock();
                                mb->SetCurrentLength((DWORD)copy.size());
                                sp->ParseData(mb, 0, (DWORD)copy.size());
                                for (int k = 0; k < 16; k++) {
                                    DWORD sflags = 0; WORD snum = 0; IMFSample_ *samp = nullptr;
                                    if (sp->GetNextSample(&sflags, &snum, &samp) < 0 || !samp) break;
                                    samp->Release();
                                }
                            }
                            mb->Release();
                        }
                    }
                    sp->Release();
                }
            }
            ci->Release();
        }
    }

    /* 3. ASF Indexer status blob parser */
    if ((mode & 1) == 1 && !copy.empty()) {
        IMFASFIndexer_ *idx = nullptr;
        if (tt_MFCreateASFIndexer(&idx) >= 0 && idx) {
            idx->SetIndexStatus(copy.data(), (DWORD)copy.size(), (mode & 2) ? TRUE : FALSE);
            idx->Release();
        }
    }

    /* 4. Media Foundation binary format / attribute blob parsers (src/mfformat.cpp + src/mfplat.cpp) */
    if ((mode & 4) && !copy.empty()) {
        IMFMediaType_ *mt = nullptr;
        if (tt_mf_create_media_type(&mt) >= 0 && mt) {
            typedef HRESULT (WINAPI *init_blob_t)(IMFAttributes_ *, const BYTE *, UINT);
            typedef HRESULT (WINAPI *init_mt_t)(IMFMediaType_ *, const void *, UINT, const GUID *);
            typedef HRESULT (WINAPI *init_vf_t)(IMFMediaType_ *, const void *, UINT);
            typedef HRESULT (WINAPI *calc_img_t)(const void *, UINT, UINT *, BOOL *);
            typedef HRESULT (WINAPI *val_sz_t)(GUID, BYTE *, UINT32);
            static const init_blob_t p_blob = (init_blob_t)tt_builtin_lookup("mfplat", "MFInitAttributesFromBlob");
            static const init_vf_t p_wfx = (init_vf_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromWaveFormatEx");
            static const init_vf_t p_vf = (init_vf_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromMFVideoFormat");
            static const init_mt_t p_vih = (init_mt_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromVideoInfoHeader");
            static const init_mt_t p_vih2 = (init_mt_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromVideoInfoHeader2");
            static const init_mt_t p_m1 = (init_mt_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromMPEG1VideoInfo");
            static const init_mt_t p_m2 = (init_mt_t)tt_builtin_lookup("mfplat", "MFInitMediaTypeFromMPEG2VideoInfo");
            static const calc_img_t p_img = (calc_img_t)tt_builtin_lookup("mfplat", "MFCalculateBitmapImageSize");
            static const val_sz_t p_val = (val_sz_t)tt_builtin_lookup("mfplat", "MFValidateMediaTypeSize");

            switch ((mode >> 3) & 7) {
            case 0: if (p_blob) p_blob(mt, copy.data(), (UINT)copy.size()); break;
            case 1: if (p_wfx) p_wfx(mt, copy.data(), (UINT)copy.size()); break;
            case 2: if (p_vf) p_vf(mt, copy.data(), (UINT)copy.size()); break;
            case 3: if (p_vih) p_vih(mt, copy.data(), (UINT)copy.size(), nullptr); break;
            case 4: if (p_vih2) p_vih2(mt, copy.data(), (UINT)copy.size(), nullptr); break;
            case 5: if (p_m1) p_m1(mt, copy.data(), (UINT)copy.size(), nullptr); break;
            case 6: if (p_m2) p_m2(mt, copy.data(), (UINT)copy.size(), nullptr); break;
            default: {
                UINT img = 0; BOOL known = FALSE;
                if (p_img) p_img(copy.data(), (UINT)copy.size(), &img, &known);
                if (p_val && copy.size() >= 16) {
                    GUID fg; memcpy(&fg, copy.data(), 16);
                    p_val(fg, copy.data() + 16, (UINT32)(copy.size() - 16));
                }
                break;
            }
            }
            mt->Release();
        }
    }

    return 0;
}
