/* src/util/pe_view.h: tt_pe_checksum_update adds 4 bytes at a time; the sum is that of the 16-bit loop it replaced (kept here as
 * the reference), for every length, start, split into calls and carry (a host program). */
#include "util/pe_view.h"
#include <stdio.h>
#include <vector>

static inline uint32_t old_update(uint32_t sum, size_t off, const void *data, size_t len)
{
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t i = 0;
    if ((off & 1u) && len) {
        sum += static_cast<uint32_t>(p[0]) << 8;
        sum = (sum & 0xFFFFu) + (sum >> 16);
        i = 1;
    }
    for (; i + 1 < len; i += 2) {
        sum += static_cast<uint32_t>(p[i]) | (static_cast<uint32_t>(p[i + 1]) << 8);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (i < len) {
        sum += static_cast<uint32_t>(p[i]);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return sum;
}

static int bad;
static void same(const char *what, uint32_t have, uint32_t want, size_t a, size_t b, size_t c)
{
    if (have != want && bad++ < 10) printf("FAIL %s (%zu, %zu, %zu): %x, not %x\n", what, a, b, c, have, want);
}
int main()
{
    std::vector<uint8_t> rnd(4096), ones(4096, 0xFF), zero(4096, 0);
    uint32_t x = 2463534242u;
    for (uint8_t &v : rnd) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; v = (uint8_t)(x >> 11); }
    for (const std::vector<uint8_t> *d : { &rnd, &ones, &zero })
        for (size_t start = 0; start < 9; start++) {            /* every alignment of the data */
            const uint8_t *p = d->data() + start;
            for (size_t len = 0; len < 70; len++) {
                for (size_t off = 0; off < 2; off++)            /* an even and an odd place in the file */
                    for (uint32_t sum : { 0u, 1u, 0x8000u, 0xFFFEu, 0xFFFFu })
                        same("one call", tt_pe_checksum_update(sum, off, p, len), old_update(sum, off, p, len), start, len, off);
                const uint32_t whole = old_update(0, 0, p, len);
                for (size_t a = 0; a <= len; a++)               /* two and three calls, the carry handed on */
                    for (size_t b = a; b <= len; b++) {
                        uint32_t s = tt_pe_checksum_update(0, 0, p, a);
                        s = tt_pe_checksum_update(s, a, p + a, b - a);
                        same("split", tt_pe_checksum_update(s, b, p + b, len - b), whole, a, b, len);
                    }
            }
        }
    /* A start of more than 16 bits (two sums added): the same after the last fold. From 0xFFFFFFFF the old loop overflowed its
     * 32 bits and lost a carry, which no caller can reach; there the reference starts from the folded sum. */
    for (uint32_t sum : { 0x10000u, 0x1FFFEu, 0xFFFF0000u, 0xFFFFFFFFu })
        for (size_t len = 0; len < 40; len++) {
            const uint32_t have = tt_pe_checksum_finalize(tt_pe_checksum_update(sum, 0, ones.data(), len), len);
            const uint32_t folded = (sum & 0xFFFFu) + (sum >> 16);
            same("a wide sum, folded", have, tt_pe_checksum_finalize(old_update(folded, 0, ones.data(), len), len), sum, len, 0);
            if (sum != 0xFFFFFFFFu) same("a wide sum", have, tt_pe_checksum_finalize(old_update(sum, 0, ones.data(), len), len), sum, len, 0);
        }
    /* large: every addition carries; odd length, unaligned start; the field itself left out as CheckSumMappedFile does */
    std::vector<uint8_t> big((48u << 20) + 8, 0xFF);
    for (size_t i = 0; i < big.size(); i += 4099) big[i] = (uint8_t)i;
    const size_t n = (48u << 20) + 5;
    same("large", tt_pe_checksum_update(0, 0, big.data() + 1, n), old_update(0, 0, big.data() + 1, n), 1, n, 0);
    uint32_t skipped = tt_pe_checksum_update_skip(0, 0, rnd.data(), 4095, 0x150, 4);
    for (int i = 0; i < 4; i++) rnd[0x150 + i] = 0;
    same("skip", skipped, old_update(0, 0, rnd.data(), 4095), 0x150, 4, 0);
    puts(bad ? "FAIL" : "PE_CHECKSUM OK");
    return bad != 0;
}
