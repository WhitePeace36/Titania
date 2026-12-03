/* RichEdit's RTF reader and writer (src/richedit_rtf.cpp): read, write the whole document back, read
 * that again; is_rtf and the code page decoder on the raw bytes. */
#include "fuzz_common.h"
#include "richedit.h"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    std::vector<char> copy(data, data + size);
    const char *s = copy.data();
    tt_re::is_rtf(s, size);
    if (size > 2) tt_re::cp_decode(932 + (data[0] & 3) * 4, s + 1, size - 1);   /* 932, 936, 940 (unknown), 944 */
    tt_re::doc d;
    if (!tt_re::rtf_read(s, size, tt_re::CF(), tt_re::PF(), size & 1, &d)) return 0;
    if (d.text.size() != d.cf.size() || d.text.size() != d.pf.size()) abort();
    for (uint16_t c : d.cf) if (c >= d.cfs.size()) abort();
    for (uint16_t p : d.pf) if (p >= d.pfs.size()) abort();
    std::string out = tt_re::rtf_write(d, 0, d.size());
    tt_re::doc d2;
    tt_re::rtf_read(out.data(), out.size(), tt_re::CF(), tt_re::PF(), false, &d2);
    if (d.size() > 2) tt_re::rtf_write(d, 1, d.size() - 1);
    return 0;
}
