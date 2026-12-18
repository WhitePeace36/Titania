/* Cabinet Compression API (src/cabinet.cpp): exercises MSZIP, XPRESS, XPRESS_HUFF, and
 * LZMS raw & buffer-mode decompressors (mszip_decompress_raw, xpress_decompress_raw,
 * xhuff_decompress_raw, decompress_buffer_mode) plus compress->decompress round-trips. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "cabinet.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<uint8_t> src(in.p, in.p + in.n);

    DWORD algos[4] = { COMP_ALG_MSZIP, COMP_ALG_XPRESS, COMP_ALG_XPRESS_HUFF, COMP_ALG_LZMS };
    DWORD algo = algos[mode & 3];
    uint32_t cap = (in.u32() % 32768u) + 1u;

    if ((mode & 12) == 0) {
        /* Raw decompression with exact-sized output buffer */
        std::vector<uint8_t> dst(cap, 0);
        OutBuf o{ dst.data(), 0, dst.size() };
        DWORD err = 0;
        decompress_raw_algo(algo, src.data(), src.size(), o, &err);
        /* Also exercise size-query mode (dst == nullptr, cap == 0) for non-LZMS */
        if (algo != COMP_ALG_LZMS) {
            OutBuf q{ nullptr, 0, 0 };
            decompress_raw_algo(algo, src.data(), src.size(), q, &err);
        }
    } else if ((mode & 12) == 4) {
        /* Buffer-mode container parser + decompression */
        size_t total = 0;
        DWORD err = 0;
        decompress_buffer_mode(algo, src.data(), src.size(), nullptr, 0, &total, &err);
        if (total <= 65536) {
            std::vector<uint8_t> dst(total ? total : 1, 0);
            decompress_buffer_mode(algo, src.data(), src.size(), dst.data(), total, &total, &err);
        }
    } else {
        /* Compress -> decompress round-trip across MSZIP, XPRESS, XPRESS_HUFF, LZMS */
        size_t n = src.size() > 4096 ? 4096 : src.size();
        std::vector<uint8_t> comp;
        uint32_t level = (mode & 16) ? 1u : 0u;
        if (mode & 32) {
            if (compress_buffer_mode(algo, 1024, level, src.data(), n, comp)) {
                size_t total = 0;
                DWORD err = 0;
                std::vector<uint8_t> rt(n ? n : 1, 0);
                if (!decompress_buffer_mode(algo, comp.data(), comp.size(), rt.data(), n, &total, &err) ||
                    total != n || (n && memcmp(rt.data(), src.data(), n) != 0))
                    abort();
            }
        } else {
            if (compress_raw_algo(algo, src.data(), n, level, comp) && n > 0) {
                std::vector<uint8_t> rt(n, 0);
                OutBuf o{ rt.data(), 0, rt.size() };
                DWORD err = 0;
                if (!decompress_raw_algo(algo, comp.data(), comp.size(), o, &err) ||
                    o.n != n || memcmp(rt.data(), src.data(), n) != 0)
                    abort();
            }
        }
    }
    return 0;
}
