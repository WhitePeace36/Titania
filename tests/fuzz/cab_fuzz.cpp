/* Cabinets (src/cab.cpp, with lzx.cpp and zlib): header, folder and file tables, then every file
 * extracted. What extract hands out must stay inside each file's size, in order. */
#include "fuzz_common.h"
#include "cab.h"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    tt_cab c;
    tt_cab_from_memory(c, data, size);
    if (!c.open()) return 0;
    if (c.files.size() > 4096) return 0;
    std::vector<uint64_t> got(c.files.size());
    std::vector<bool> fin(c.files.size());
    c.extract([&](size_t i, const uint8_t *d, size_t n, bool last) {
        if (i >= c.files.size() || fin[i]) abort();
        if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
        got[i] += n;
        if (got[i] > c.files[i].size) abort();
        if (last) fin[i] = true;
        return true;
    });
    /* only some files wanted */
    std::vector<bool> want(c.files.size());
    for (size_t i = 0; i < want.size(); i += 2) want[i] = true;
    c.extract([&](size_t i, const uint8_t *, size_t, bool) { if (i >= want.size() || !want[i]) abort(); return true; }, want);
    return 0;
}
