/* Direct3D Retained Mode .x file text & binary parser (src/d3drm.cpp): exercises xfile_parse
 * (XTextParser & XBinParser for 32/64-bit floats), D3DRMMeshBuilder::Load, D3DRMFrame::Load,
 * and IDirect3DRM3::Load from memory (D3DRMLOAD_FROMMEMORY_). */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "d3drm.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    std::vector<char> buf(in.n + 1, 0);
    if (in.n) memcpy(buf.data(), in.p, in.n);

    /* 1. Direct xfile_parse on raw bytes */
    {
        std::vector<XNode> roots;
        xfile_parse(buf.data(), in.n, roots);
    }

    /* 2. D3DRMMeshBuilder::load_impl from memory */
    D3DRMLOADMEMORY_ mem{ buf.data(), (DWORD)in.n };
    if ((mode & 3) == 0) {
        auto *mb = new (std::nothrow) D3DRMMeshBuilder();
        if (mb) {
            DWORD load_opts = D3DRMLOAD_FROMMEMORY_ | ((mode & 4) ? D3DRMLOAD_BYPOSITION_ : 0u);
            DWORD pos_idx = (mode >> 3) & 3;
            void *oid = (mode & 4) ? (void *)&pos_idx : nullptr;
            mb->load_impl(&mem, oid, load_opts, nullptr, nullptr);
            D3DRMBOX_ box{};
            mb->get_box_impl(&box);
            mb->release();
        }
    } else if ((mode & 3) == 1) {
        /* D3DRMFrame::load_impl from memory */
        auto *fr = new (std::nothrow) D3DRMFrame();
        if (fr) {
            fr->load_impl(&mem, nullptr, D3DRMLOAD_FROMMEMORY_, nullptr, nullptr);
            fr->release();
        }
    } else {
        /* Also test xfile_parse with forced valid xof text/binary headers so fuzzer explores
         * deeper parser states immediately even from raw mutations */
        std::string wrapped;
        if (mode & 4) wrapped.assign("xof 0302txt 0032\n", 17);
        else          wrapped.assign((mode & 8) ? "xof 0302bin 0064" : "xof 0302bin 0032", 16);
        wrapped.append(buf.data(), in.n);
        std::vector<XNode> roots;
        if (xfile_parse(wrapped.data(), wrapped.size(), roots) == D3DRM_OK_) {
            D3DRMLOADMEMORY_ wmem{ (void *)wrapped.data(), (DWORD)wrapped.size() };
            auto *mb = new (std::nothrow) D3DRMMeshBuilder();
            if (mb) {
                mb->load_impl(&wmem, nullptr, D3DRMLOAD_FROMMEMORY_, nullptr, nullptr);
                mb->release();
            }
        }
    }
    return 0;
}
