/* LZX frames as cabinets store them (src/lzx.cpp). Byte 0: the window (15..21 bits); then frames of
 * [u16 compressed length][u16 uncompressed length][data]. Each frame decodes into a buffer of exactly
 * its uncompressed length, so ASan sees a write past it. */
#include "fuzz_common.h"
#include "cab.h"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    tt_lzx l;
    if (!l.init(15 + in.byte() % 7)) abort();
    while (in.n >= 4) {
        size_t clen = in.byte() | in.byte() << 8, ulen = in.byte() | in.byte() << 8;
        if (clen > in.n) clen = in.n;
        if (!ulen) ulen = 1;
        if (ulen > 32768) ulen = 32768;
        uint8_t *src = (uint8_t *)malloc(clen ? clen : 1), *dst = (uint8_t *)malloc(ulen);
        memcpy(src, in.p, clen);
        in.p += clen; in.n -= clen;
        bool ok = l.frame(src, clen, dst, ulen);
        free(src); free(dst);
        if (!ok) break;
    }
    return 0;
}
