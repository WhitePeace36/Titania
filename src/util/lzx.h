/*
 * Unified LZX / LZXD Huffman delta decoder shared by mspatcha (PA19) and msdelta (PA30).
 */
#ifndef TT_UTIL_LZX_H
#define TT_UTIL_LZX_H

#include "titania.h"
#include "endian.h"
#include "try_alloc.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

namespace tt {

struct LzxOptions {
    bool chunked = false;   /* PA19: 2-byte LE framed <=32 KiB chunks; PA30: continuous stream */
    bool e8_header = false; /* PA19: optional 1-bit + 32-bit E8 translation size header */
    bool (*progress)(void *ctx, size_t done, size_t total, bool *cancelled) = nullptr;
    void *progress_ctx = nullptr;
};

struct LzxDecoder {
    using Options = LzxOptions;
    static constexpr uint32_t EXTRA_BITS[51] = {
        0,0,0,0, 1,1,2,2, 3,3,4,4, 5,5,6,6, 7,7,8,8, 9,9,10,10, 11,11,12,12, 13,13,14,14,
        15,15,16,16, 17,17,17,17, 17,17,17,17, 17,17,17,17, 17,17,17
    };
    static constexpr uint32_t BASE_POS[51] = {
        0,1,2,3, 4,6,8,12, 16,24,32,48, 64,96,128,192, 256,384,512,768,
        1024,1536,2048,3072, 4096,6144,8192,12288, 16384,24576,32768,49152,
        65536,98304,131072,196608, 262144,393216,524288,655360, 786432,917504,
        1048576,1179648, 1310720,1441792,1572864,1703936, 1835008,1966080,2097152
    };

    struct HuffTab {
        std::vector<uint16_t> fast;
        std::vector<uint16_t> left, right;
        uint32_t tbits = 0;

        static bool try_fill(std::vector<uint16_t> &v, size_t n, uint16_t val, bool *oom)
        {
            if (v.capacity() < n && !tt::try_vec_grow(v, n)) {
                if (oom) *oom = true;
                return false;
            }
            v.assign(n, val);
            return true;
        }

        bool build(const uint8_t *lens, uint32_t nsyms, uint32_t tb, bool *oom = nullptr)
        {
            tbits = tb;
            uint32_t tsz = 1u << tb;
            size_t tcap = (size_t)nsyms * 2u + 16u;
            if (!try_fill(fast, tsz, 0xFFFFu, oom) ||
                !try_fill(left, tcap, 0u, oom) ||
                !try_fill(right, tcap, 0u, oom))
                return false;
            uint32_t pos = 0, next_sym = nsyms;
            for (uint32_t bit = 1; bit <= tb; bit++) {
                uint32_t step = 1u << (tb - bit);
                for (uint32_t sym = 0; sym < nsyms; sym++) {
                    if (lens[sym] != bit) continue;
                    if (pos + step > tsz) return false;
                    for (uint32_t j = 0; j < step; j++) fast[pos + j] = (uint16_t)sym;
                    pos += step;
                }
            }
            if (pos == tsz) return true;
            pos <<= (16u - tb);
            uint32_t tmask = 1u << 15;
            for (uint32_t bit = tb + 1; bit <= 16; bit++) {
                uint32_t step = 1u << (16u - bit);
                for (uint32_t sym = 0; sym < nsyms; sym++) {
                    if (lens[sym] != bit) continue;
                    if (pos + step > (1u << 16)) return false;
                    uint32_t leaf = pos >> (16u - tb);
                    if (fast[leaf] == 0xFFFFu) {
                        if (next_sym >= left.size()) return false;
                        fast[leaf] = (uint16_t)next_sym++;
                    }
                    uint32_t cur = fast[leaf];
                    for (uint32_t b = tb + 1; b < bit; b++) {
                        uint32_t dir = (pos & (tmask >> (b - 1))) ? 1u : 0u;
                        uint16_t &ch = dir ? right[cur] : left[cur];
                        if (!ch) {
                            if (next_sym >= left.size()) return false;
                            ch = (uint16_t)next_sym++;
                        }
                        cur = ch;
                    }
                    ((pos & (tmask >> (bit - 1))) ? right[cur] : left[cur]) = (uint16_t)sym;
                    pos += step;
                }
            }
            return pos == (1u << 16);
        }
    };

    const uint8_t *in = nullptr;
    size_t in_len = 0, in_pos = 0;
    uint64_t bit_buf = 0;
    int bit_cnt = 0;
    int eof_words = 0;

    uint8_t main_lens[656] = {};
    uint8_t len_lens[249] = {};
    uint8_t align_lens[8] = {};
    uint8_t pre_lens[20] = {};
    HuffTab h_main, h_len, h_align, h_pre;

    void fill_bits(int n)
    {
        while (bit_cnt < n && bit_cnt <= 48) {
            uint16_t w = 0;
            if (in_pos < in_len && in_len - in_pos >= 2u) {
                w = tt_rd16_le(in + in_pos);
                in_pos += 2u;
            } else if (in_pos < in_len) {
                w = in[in_pos++];
                eof_words++;
            } else {
                eof_words++;
            }
            bit_buf |= ((uint64_t)w) << (48 - bit_cnt);
            bit_cnt += 16;
        }
    }

    uint32_t read_bits(int n)
    {
        if (!n) return 0;
        fill_bits(n);
        uint32_t v = (uint32_t)(bit_buf >> (64 - n));
        bit_buf <<= n;
        bit_cnt -= n;
        return v;
    }

    bool decode_huff(const HuffTab &t, const uint8_t *lens, uint32_t nsyms, uint32_t &out_sym)
    {
        fill_bits(16);
        uint32_t sym = t.fast[bit_buf >> (64 - t.tbits)];
        if (sym == 0xFFFFu) return false;
        if (sym >= nsyms) {
            uint64_t mask = 1ULL << (63 - t.tbits);
            while (sym >= nsyms) {
                sym = (bit_buf & mask) ? t.right[sym] : t.left[sym];
                mask >>= 1;
                if (!mask && sym >= nsyms) return false;
            }
        }
        uint8_t l = lens[sym];
        if (!l || l > 16) return false;
        bit_buf <<= l;
        bit_cnt -= l;
        out_sym = sym;
        return true;
    }

    bool read_lens(uint8_t *lens, uint32_t first, uint32_t last, bool *oom)
    {
        for (int i = 0; i < 20; i++) pre_lens[i] = (uint8_t)read_bits(4);
        if (eof_words > 4) return false;
        if (!h_pre.build(pre_lens, 20, 6, oom)) return false;
        for (uint32_t x = first; x < last;) {
            if (eof_words > 4) return false;
            uint32_t sym = 0;
            if (!decode_huff(h_pre, pre_lens, 20, sym)) return false;
            if (sym == 17) {
                uint32_t run = read_bits(4) + 4u;
                if (run > last - x) return false;
                while (run--) lens[x++] = 0;
            } else if (sym == 18) {
                uint32_t run = read_bits(5) + 20u;
                if (run > last - x) return false;
                while (run--) lens[x++] = 0;
            } else if (sym == 19) {
                uint32_t run = read_bits(1) + 4u;
                uint32_t s2 = 0;
                if (!decode_huff(h_pre, pre_lens, 20, s2) || s2 > 16) return false;
                uint8_t val = (uint8_t)((lens[x] + 17u - s2) % 17u);
                if (run > last - x) return false;
                while (run--) lens[x++] = val;
            } else if (sym <= 16) {
                lens[x] = (uint8_t)((lens[x] + 17u - sym) % 17u);
                x++;
            } else {
                return false;
            }
        }
        return true;
    }

    bool decode(const uint8_t *src, size_t src_len, const uint8_t *old_buf, size_t old_len,
                uint8_t *dst, size_t dst_len, uint32_t win_bits,
                const LzxOptions &opt = LzxOptions{}, bool *cancelled = nullptr, bool *oom = nullptr)
    {
        if (cancelled) *cancelled = false;
        if (oom) *oom = false;
        if (win_bits < 15) win_bits = 15;
        if (win_bits > 25) win_bits = 25;
        uint32_t win_size = 1u << win_bits;
        if (win_size > 32u * 1024u * 1024u) return false;
        if (dst_len == 0) return true;
        if (!tt::can_alloc_hw(win_size)) {
            if (oom) *oom = true;
            return false;
        }
        std::unique_ptr<uint8_t[]> win(new (std::nothrow) uint8_t[win_size]());
        if (!win) {
            if (oom) *oom = true;
            return false;
        }
        if (old_buf && old_len > 0) {
            size_t pre = std::min<size_t>(old_len, win_size);
            memcpy(win.get() + (win_size - pre), old_buf + (old_len - pre), pre);
        }

        uint32_t win_pos = 0, r0 = 1, r1 = 1, r2 = 1;
        uint32_t num_pos_slots = (win_bits <= 19) ? (win_bits * 2u) : (win_bits == 20 ? 42u : 50u);
        uint32_t main_elems = 256u + num_pos_slots * 8u;
        memset(main_lens, 0, sizeof main_lens);
        memset(len_lens, 0, sizeof len_lens);

        size_t stream_pos = 0;
        size_t out_pos = 0;
        bool first_chunk = true;
        uint32_t e8_size = 0;
        uint32_t btype = 0, rem = 0;
        bool uncomp_odd = false;

        if (!opt.chunked) {
            in = src;
            in_len = src_len;
            in_pos = 0;
            bit_buf = 0;
            bit_cnt = 0;
            eof_words = 0;
        }

        while (out_pos < dst_len) {
            size_t chunk_end = dst_len;
            if (opt.chunked) {
                if (src_len - stream_pos < 2u) return false;
                uint16_t clen = tt_rd16_le(src + stream_pos);
                stream_pos += 2u;
                if (clen == 0 || clen > src_len - stream_pos) return false;
                in = src + stream_pos;
                in_len = clen;
                in_pos = 0;
                stream_pos += clen;
                bit_buf = 0;
                bit_cnt = 0;
                eof_words = 0;
                chunk_end = std::min<size_t>(out_pos + 32768u, dst_len);
            }

            if (first_chunk) {
                first_chunk = false;
                if (opt.e8_header && read_bits(1)) {
                    uint32_t hi = read_bits(16);
                    uint32_t lo = read_bits(16);
                    e8_size = (hi << 16) | lo;
                }
            }

            while (out_pos < chunk_end) {
                if (rem == 0) {
                    if (eof_words > 4) return false;
                    btype = read_bits(3);
                    rem = read_bits(24);
                    if (rem == 0 || eof_words > 4) return false;
                    if (btype == 1 /* VERBATIM */ || btype == 2 /* ALIGNED */) {
                        if (btype == 2) {
                            for (int i = 0; i < 8; i++) align_lens[i] = (uint8_t)read_bits(3);
                            if (eof_words > 4 || !h_align.build(align_lens, 8, 7, oom)) return false;
                        }
                        if (!read_lens(main_lens, 0, 256, oom) ||
                            !read_lens(main_lens, 256, main_elems, oom) ||
                            !read_lens(len_lens, 0, 249, oom) ||
                            !h_main.build(main_lens, main_elems, 12, oom) ||
                            !h_len.build(len_lens, 249, 10, oom))
                            return false;
                    } else if (btype == 3 /* UNCOMPRESSED */) {
                        uncomp_odd = (rem & 1u) != 0;
                        while (bit_cnt >= 16) {
                            if (eof_words > 0) eof_words--;
                            else if (in_pos >= 2u) in_pos -= 2u;
                            bit_cnt -= 16;
                        }
                        bit_buf = 0;
                        bit_cnt = 0;
                        eof_words = 0;
                        if (in_pos > in_len || in_len - in_pos < 12u) return false;
                        r0 = tt_rd32_le(in + in_pos);
                        r1 = tt_rd32_le(in + in_pos + 4);
                        r2 = tt_rd32_le(in + in_pos + 8);
                        in_pos += 12u;
                    } else {
                        return false;
                    }
                }

                if (btype == 1 || btype == 2) {
                    while (rem > 0 && out_pos < chunk_end) {
                        if (eof_words > 4) return false;
                        uint32_t sym = 0;
                        if (!decode_huff(h_main, main_lens, main_elems, sym)) return false;
                        if (sym < 256) {
                            uint8_t b = (uint8_t)sym;
                            win[win_pos] = b;
                            win_pos = (win_pos + 1u) & (win_size - 1u);
                            dst[out_pos++] = b;
                            rem--;
                        } else {
                            uint32_t me = sym - 256u;
                            uint32_t len_hdr = me & 7u;
                            uint32_t mlen = len_hdr + 2u;
                            if (len_hdr == 7u) {
                                uint32_t extra = 0;
                                if (!decode_huff(h_len, len_lens, 249, extra)) return false;
                                mlen = extra + 9u;
                            }
                            uint32_t slot = me >> 3;
                            if (slot >= 51u) return false;
                            uint32_t off = 0;
                            if (slot == 0) {
                                off = r0;
                            } else if (slot == 1) {
                                off = r1; r1 = r0; r0 = off;
                            } else if (slot == 2) {
                                off = r2; r2 = r0; r0 = off;
                            } else {
                                uint32_t eb = EXTRA_BITS[slot];
                                uint32_t extra = 0;
                                if (btype == 2 && eb >= 3) {
                                    extra = read_bits((int)(eb - 3)) << 3;
                                    uint32_t al = 0;
                                    if (!decode_huff(h_align, align_lens, 8, al)) return false;
                                    extra |= al;
                                } else if (eb) {
                                    extra = read_bits((int)eb);
                                }
                                off = BASE_POS[slot] + extra - 2u;
                                r2 = r1; r1 = r0; r0 = off;
                            }
                            if (off == 0 || off > win_size || mlen > rem || mlen > chunk_end - out_pos)
                                return false;
                            uint32_t src_p = (win_pos - off) & (win_size - 1u);
                            for (uint32_t k = 0; k < mlen; k++) {
                                uint8_t b = win[src_p];
                                src_p = (src_p + 1u) & (win_size - 1u);
                                win[win_pos] = b;
                                win_pos = (win_pos + 1u) & (win_size - 1u);
                                dst[out_pos++] = b;
                            }
                            rem -= mlen;
                        }
                    }
                } else {
                    uint32_t take = (uint32_t)std::min<size_t>(rem, chunk_end - out_pos);
                    if (take > in_len - in_pos) return false;
                    for (uint32_t k = 0; k < take; k++) {
                        uint8_t b = in[in_pos++];
                        win[win_pos] = b;
                        win_pos = (win_pos + 1u) & (win_size - 1u);
                        dst[out_pos++] = b;
                    }
                    rem -= take;
                    if (rem == 0 && uncomp_odd && in_pos < in_len) in_pos++;
                }
            }

            if (opt.progress) {
                bool cancel_flag = false;
                if (!opt.progress(opt.progress_ctx, out_pos, dst_len, &cancel_flag)) {
                    if (cancelled) *cancelled = cancel_flag;
                    return false;
                }
            }
        }

        if (opt.e8_header && e8_size > 0 && dst_len > 10) {
            for (size_t i = 0; i + 10 <= dst_len; i++) {
                if (dst[i] == 0xE8) {
                    int32_t v = 0;
                    memcpy(&v, dst + i + 1, 4);
                    int32_t cur = (int32_t)i;
                    if (v >= -cur && v < (int32_t)e8_size) {
                        int32_t rel = (v >= 0) ? (v - cur) : (v + (int32_t)e8_size);
                        memcpy(dst + i + 1, &rel, 4);
                    }
                    i += 4;
                }
            }
        }
        return true;
    }
};

} // namespace tt

#endif
