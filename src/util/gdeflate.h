#pragma once
/*
 * Real Microsoft DirectStorage GDeflate codec (TileStream container + 32-stream
 * interleaved Deflate64 / RFC 1951 Huffman coding, 64 KiB tiles).
 *
 * Container layout (little-endian):
 *   u8  id             = 0x04 (kGDeflateId)
 *   u8  magic          = 0xFB (id ^ 0xFF)
 *   u16 num_tiles      = number of 64 KiB tiles (0 for 0-byte payload)
 *   u32 flags          = tile_size_idx:2 | last_tile_size:18 | reserved:12
 *                        (tile_size = 32768 << tile_size_idx; idx=1 -> 64 KiB;
 *                         last_tile_size==0 means full tile_size when num_tiles>0)
 *   u32 tile_offsets[num_tiles]:
 *       tile_offsets[0]     = compressed byte size of the last tile
 *       tile_offsets[1..N-1]= byte offset of tile i from end of tile_offsets table
 *
 * Per-tile bitstream: 32 independent bitstreams interleaved as little-endian u32 words
 * with bulk-synchronous refill (bitcnt[lane] <= 32 loads next u32 word in lane order 0..31).
 * Block headers (BFINAL, BTYPE, stored LEN, dynamic HLIT/HDIST/HCLEN + RLE lengths) are on
 * lane 0; HCLEN 3-bit code-length widths and all symbols/stored bytes are striped across
 * lanes 0..31. Supports BTYPE=0 (stored, no NLEN, no byte alignment), BTYPE=1 (fixed
 * Huffman), and BTYPE=2 (dynamic Huffman) with Deflate64 length/distance extensions.
 */
#include "titania.h"
#include "endian.h"
#include "retire_drain.h"
#include "try_alloc.h"
#include "sysv_lock.h"
#include "unwind_lock.h"
#include "unwind_undo.h"
#include <pthread.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <algorithm>
#include <memory>
#include <new>
#include <vector>

extern bool tt_process_is_shutting_down(void);

namespace tt_gdeflate {

inline constexpr uint8_t  kId              = 0x04u;
inline constexpr uint8_t  kMagic           = 0xFBu;
inline constexpr uint32_t kDefaultTileIdx  = 1u;
inline constexpr uint32_t kDefaultTileSize = 65536u;
inline constexpr uint32_t kNumStreams      = 32u;
inline constexpr uint32_t kMaxCodeBits     = 15u;
inline constexpr uint32_t kTableBits       = 10u;
inline constexpr uint32_t kTableSize       = 1u << kTableBits;
inline constexpr uint32_t kNumLitLenSyms   = 286u;
inline constexpr uint32_t kNumDistSyms     = 32u;

/* RFC 1951 + Deflate64 length table for symbols 257..285 */
inline constexpr uint16_t kLenBase[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3
};
inline constexpr uint8_t kLenExtra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16
};

/* RFC 1951 + Deflate64 distance table for symbols 0..31 (distances up to 65536) */
inline constexpr uint32_t kDistBase[32] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289,
    16385, 24577, 32769, 49153
};
inline constexpr uint8_t kDistExtra[32] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14
};

inline constexpr uint8_t kClenOrder[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

static inline uint32_t reverse_bits(uint32_t v, uint32_t n)
{
    uint32_t r = 0;
    for (uint32_t i = 0; i < n; i++) { r = (r << 1) | (v & 1u); v >>= 1; }
    return r;
}

/* ---- Canonical Huffman decoder table (primary 10-bit lookup + 15-bit fallback) ---- */

struct HuffDec {
    uint16_t fast[kTableSize];          /* (len << 10) | sym, or 0 if > kTableBits / invalid */
    uint16_t count[kMaxCodeBits + 1];
    uint32_t first_code[kMaxCodeBits + 1];
    uint16_t first_sym[kMaxCodeBits + 1];
    uint16_t syms[288];
    uint32_t max_bits = 0;

    void clear()
    {
        memset(fast, 0, sizeof fast);
        memset(count, 0, sizeof count);
        memset(first_code, 0, sizeof first_code);
        memset(first_sym, 0, sizeof first_sym);
        memset(syms, 0, sizeof syms);
        max_bits = 0;
    }

    bool build(const uint8_t *lens, uint32_t num_syms, uint32_t max_allowed)
    {
        memset(fast, 0, sizeof fast);
        memset(count, 0, sizeof count);
        max_bits = 0;
        for (uint32_t i = 0; i < num_syms; i++) {
            if (lens[i] > max_allowed || lens[i] > kMaxCodeBits) return false;
            if (lens[i]) {
                count[lens[i]]++;
                if (lens[i] > max_bits) max_bits = lens[i];
            }
        }
        if (max_bits == 0) return false;

        /* Validate Kraft sum (must not be oversubscribed; allow single-symbol incomplete tree) */
        uint32_t left = 1;
        uint32_t total_syms = 0;
        for (uint32_t b = 1; b <= max_bits; b++) {
            left <<= 1;
            if (count[b] > left) return false;
            left -= count[b];
            total_syms += count[b];
        }
        if (left != 0 && !(total_syms == 1 && max_bits == 1)) return false;

        uint32_t code = 0;
        uint16_t off = 0;
        uint16_t next_idx[kMaxCodeBits + 1] = {};
        for (uint32_t b = 1; b <= max_bits; b++) {
            first_code[b] = code;
            first_sym[b] = off;
            next_idx[b] = off;
            off = (uint16_t)(off + count[b]);
            code = (code + count[b]) << 1;
        }
        for (uint32_t s = 0; s < num_syms; s++) {
            uint8_t l = lens[s];
            if (!l) continue;
            uint16_t idx = next_idx[l]++;
            syms[idx] = (uint16_t)s;
            if (l <= kTableBits) {
                uint32_t c = first_code[l] + (uint32_t)(idx - first_sym[l]);
                uint32_t rc = reverse_bits(c, l);
                uint32_t step = 1u << l;
                uint16_t entry = (uint16_t)(((uint32_t)l << 10) | s);
                for (uint32_t k = rc; k < kTableSize; k += step) fast[k] = entry;
            }
        }
        return true;
    }

    inline bool decode(uint64_t &bitbuf, uint32_t &bitcnt, uint32_t &sym_out) const
    {
        uint16_t e = fast[bitbuf & (kTableSize - 1u)];
        if (e) {
            uint32_t l = e >> 10;
            if (l > bitcnt) return false;
            bitbuf >>= l;
            bitcnt -= l;
            sym_out = e & 0x3FFu;
            return true;
        }
        uint32_t code = 0;
        for (uint32_t b = 1; b <= max_bits; b++) {
            if (b > bitcnt) return false;
            code = (code << 1) | (uint32_t)((bitbuf >> (b - 1u)) & 1u);
            if (count[b] && code >= first_code[b] && code - first_code[b] < count[b]) {
                sym_out = syms[first_sym[b] + (code - first_code[b])];
                bitbuf >>= b;
                bitcnt -= b;
                return true;
            }
        }
        return false;
    }
};

/* ---- 32-stream cooperative bit reader ---- */

struct Stream32Reader {
    const uint8_t *data;
    size_t size;
    size_t pos;
    uint64_t bitbuf[kNumStreams];
    uint32_t bitcnt[kNumStreams];
    uint32_t pad_bits[kNumStreams]; /* virtual zero bits past EOF */

    void init(const uint8_t *p, size_t n)
    {
        data = p;
        size = n;
        pos = 0;
        memset(bitbuf, 0, sizeof bitbuf);
        memset(bitcnt, 0, sizeof bitcnt);
        memset(pad_bits, 0, sizeof pad_bits);
    }

    inline uint32_t read_u32(uint32_t &pad_out)
    {
        if (pos + 4 <= size) {
            uint32_t w = tt_rd32_le(data + pos);
            pos += 4;
            pad_out = 0;
            return w;
        }
        if (pos < size) {
            uint32_t w = 0;
            size_t rem = size - pos;
            for (size_t i = 0; i < rem; i++) w |= (uint32_t)data[pos + i] << (8u * i);
            pos = size;
            pad_out = (uint32_t)((4 - rem) * 8);
            return w;
        }
        pad_out = 32;
        return 0;
    }

    inline void refill_all()
    {
        for (uint32_t s = 0; s < kNumStreams; s++) {
            if (bitcnt[s] <= 32u) {
                uint32_t pad = 0;
                uint32_t w = read_u32(pad);
                bitbuf[s] |= (uint64_t)w << bitcnt[s];
                bitcnt[s] += 32u;
                pad_bits[s] += pad;
            }
        }
    }

    inline bool consume_ok(uint32_t lane, uint32_t n)
    {
        if (n > bitcnt[lane]) return false;
        uint32_t real_bits = bitcnt[lane] > pad_bits[lane] ? (bitcnt[lane] - pad_bits[lane]) : 0u;
        if (n > real_bits) return false;
        return true;
    }

    inline bool read_bits(uint32_t lane, uint32_t n, uint32_t &out)
    {
        if (!consume_ok(lane, n)) return false;
        out = (n == 32u) ? (uint32_t)bitbuf[lane] : (uint32_t)(bitbuf[lane] & ((1ull << n) - 1ull));
        bitbuf[lane] >>= n;
        bitcnt[lane] -= n;
        return true;
    }

    inline bool decode_sym(uint32_t lane, const HuffDec &h, uint32_t &sym)
    {
        uint32_t before = bitcnt[lane];
        uint32_t real_bits = before > pad_bits[lane] ? (before - pad_bits[lane]) : 0u;
        if (!h.decode(bitbuf[lane], bitcnt[lane], sym)) return false;
        return (before - bitcnt[lane]) <= real_bits;
    }
};

static inline void build_fixed_tables(HuffDec &litlen, HuffDec &dist)
{
    uint8_t ll[288];
    for (uint32_t i = 0; i < 144; i++) ll[i] = 8;
    for (uint32_t i = 144; i < 256; i++) ll[i] = 9;
    for (uint32_t i = 256; i < 280; i++) ll[i] = 7;
    for (uint32_t i = 280; i < 288; i++) ll[i] = 8;
    uint8_t dl[32];
    memset(dl, 5, sizeof dl);
    litlen.build(ll, 288, kMaxCodeBits);
    dist.build(dl, 32, kMaxCodeBits);
}

struct DecompScratch {
    HuffDec litlen, dist, clen;
};

static inline bool decompress_tile(const uint8_t *src, size_t src_size, uint8_t *dst, size_t dst_size, DecompScratch &sc)
{
    if (!src_size) return dst_size == 0;
    Stream32Reader r;
    r.init(src, src_size);
    size_t out_pos = 0;
    uint32_t bfinal = 0;
    HuffDec &litlen_dec = sc.litlen;
    HuffDec &dist_dec = sc.dist;
    HuffDec &clen_dec = sc.clen;

    do {
        r.refill_all();
        uint32_t hdr = 0;
        if (!r.read_bits(0, 3, hdr)) return false;
        bfinal = hdr & 1u;
        uint32_t btype = (hdr >> 1) & 3u;

        if (btype == 0u) {
            /* Stored block: 16-bit LEN on lane 0 (no NLEN, no byte alignment), bytes striped across 32 lanes */
            r.refill_all();
            uint32_t len = 0;
            if (!r.read_bits(0, 16, len)) return false;
            if (len > dst_size - out_pos) return false;
            uint32_t rem = len;
            while (rem > 0) {
                r.refill_all();
                uint32_t n = rem < kNumStreams ? rem : kNumStreams;
                for (uint32_t s = 0; s < n; s++) {
                    uint32_t b = 0;
                    if (!r.read_bits(s, 8, b)) return false;
                    dst[out_pos++] = (uint8_t)b;
                }
                rem -= n;
            }
        } else if (btype == 1u || btype == 2u) {
            if (btype == 1u) {
                build_fixed_tables(litlen_dec, dist_dec);
            } else {
                r.refill_all();
                uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (!r.read_bits(0, 5, hlit) || !r.read_bits(0, 5, hdist) || !r.read_bits(0, 4, hclen))
                    return false;
                uint32_t nlit = hlit + 257u;
                uint32_t ndist = hdist + 1u;
                uint32_t nclen = hclen + 4u;
                if (nlit > kNumLitLenSyms || ndist > kNumDistSyms) return false;

                uint8_t clen_lens[19] = {};
                r.refill_all();
                for (uint32_t i = 0; i < nclen; i++) {
                    uint32_t v = 0;
                    if (!r.read_bits(i, 3, v)) return false;
                    clen_lens[kClenOrder[i]] = (uint8_t)v;
                }
                if (!clen_dec.build(clen_lens, 19, 7)) return false;

                uint8_t code_lens[kNumLitLenSyms + kNumDistSyms] = {};
                uint32_t total = nlit + ndist;
                uint32_t idx = 0;
                while (idx < total) {
                    r.refill_all();
                    uint32_t sym = 0;
                    if (!r.decode_sym(0, clen_dec, sym)) return false;
                    if (sym < 16u) {
                        code_lens[idx++] = (uint8_t)sym;
                    } else if (sym == 16u) {
                        if (idx == 0) return false;
                        uint32_t extra = 0;
                        if (!r.read_bits(0, 2, extra)) return false;
                        uint32_t rep = 3u + extra;
                        if (idx + rep > total) return false;
                        uint8_t prev = code_lens[idx - 1u];
                        for (uint32_t k = 0; k < rep; k++) code_lens[idx++] = prev;
                    } else if (sym == 17u) {
                        uint32_t extra = 0;
                        if (!r.read_bits(0, 3, extra)) return false;
                        uint32_t rep = 3u + extra;
                        if (idx + rep > total) return false;
                        for (uint32_t k = 0; k < rep; k++) code_lens[idx++] = 0;
                    } else if (sym == 18u) {
                        uint32_t extra = 0;
                        if (!r.read_bits(0, 7, extra)) return false;
                        uint32_t rep = 11u + extra;
                        if (idx + rep > total) return false;
                        for (uint32_t k = 0; k < rep; k++) code_lens[idx++] = 0;
                    } else {
                        return false;
                    }
                }
                if (code_lens[256] == 0) return false; /* EOB must be present */
                if (!litlen_dec.build(code_lens, nlit, kMaxCodeBits)) return false;
                bool any_dist = false;
                for (uint32_t i = 0; i < ndist; i++) if (code_lens[nlit + i]) { any_dist = true; break; }
                if (any_dist) {
                    if (!dist_dec.build(code_lens + nlit, ndist, kMaxCodeBits)) return false;
                } else {
                    dist_dec.clear();
                }
            }

            /* 32-lane symbol decode loop */
            bool block_done = false;
            while (!block_done) {
                uint32_t syms[kNumStreams];
                uint32_t lens[kNumStreams];
                uint32_t dists[kNumStreams];
                uint32_t active = kNumStreams;
                bool any_match = false;

                r.refill_all();
                for (uint32_t s = 0; s < kNumStreams; s++) {
                    uint32_t sym = 0;
                    if (!r.decode_sym(s, litlen_dec, sym)) return false;
                    syms[s] = sym;
                    if (sym == 256u) {
                        active = s;
                        block_done = true;
                        break;
                    } else if (sym > 256u) {
                        uint32_t li = sym - 257u;
                        if (li >= 29u) return false;
                        uint32_t ex = 0;
                        if (kLenExtra[li] && !r.read_bits(s, kLenExtra[li], ex)) return false;
                        lens[s] = (uint32_t)kLenBase[li] + ex;
                        any_match = true;
                    }
                }
                if (any_match) {
                    if (dist_dec.max_bits == 0) return false;
                    r.refill_all();
                    for (uint32_t s = 0; s < active; s++) {
                        if (syms[s] <= 256u) continue;
                        uint32_t ds = 0;
                        if (!r.decode_sym(s, dist_dec, ds) || ds >= kNumDistSyms) return false;
                        uint32_t ex = 0;
                        if (kDistExtra[ds] && !r.read_bits(s, kDistExtra[ds], ex)) return false;
                        dists[s] = kDistBase[ds] + ex;
                    }
                }
                for (uint32_t s = 0; s < active; s++) {
                    if (syms[s] < 256u) {
                        if (out_pos >= dst_size) return false;
                        dst[out_pos++] = (uint8_t)syms[s];
                    } else {
                        uint32_t mlen = lens[s];
                        uint32_t dist = dists[s];
                        if (dist == 0 || dist > out_pos || mlen > dst_size - out_pos) return false;
                        size_t src_off = out_pos - dist;
                        for (uint32_t k = 0; k < mlen; k++) dst[out_pos++] = dst[src_off + k];
                    }
                }
            }
        } else {
            return false; /* reserved BTYPE=3 */
        }
    } while (!bfinal);

    return out_pos == dst_size;
}

/* ---- Fallible vector helpers (-fno-exceptions) ---- */

template <typename T>
static inline bool try_vec_reserve(std::vector<T> &v, size_t n)
{
    if (n <= v.capacity()) return true;
    if (n > v.max_size()) return false;
    size_t bytes = 0;
    if (__builtin_mul_overflow(n, sizeof(T), &bytes)) return false;
    if (v.empty()) std::vector<T>().swap(v);
    if (!tt::try_alloc_probe(bytes)) return false;
    v.reserve(n);
    return true;
}

template <typename T>
static inline bool try_vec_resize(std::vector<T> &v, size_t n)
{
    if (n > v.max_size()) return false;
    if (n > v.capacity()) {
        size_t bytes = 0;
        if (__builtin_mul_overflow(n, sizeof(T), &bytes)) return false;
        std::vector<T>().swap(v);
        if (!tt::try_alloc_probe(bytes)) return false;
        v.reserve(n);
    }
    v.resize(n);
    return true;
}

/* ---- 32-stream lock-step cooperative bit writer ---- */

struct Stream32Writer {
    struct Step { uint8_t lane; uint8_t nbits; uint32_t val; };
    /* Replay-exact cooperative word interleaver: emits u32 words in identical order to Stream32Reader::refill_all() */
    std::vector<uint32_t> lane_words[kNumStreams];
    uint64_t acc_buf[kNumStreams] = {};
    uint32_t acc_cnt[kNumStreams] = {};
    std::vector<uint32_t> refill_marks;
    struct Consume { uint8_t lane; uint8_t nbits; };
    std::vector<Consume> ops;
    bool oom = false;

    void write_bits(uint32_t lane, uint32_t val, uint32_t nbits)
    {
        if (!nbits || oom) return;
        uint64_t mask = (nbits == 32u) ? 0xFFFFFFFFull : ((1ull << nbits) - 1ull);
        acc_buf[lane] |= ((uint64_t)val & mask) << acc_cnt[lane];
        acc_cnt[lane] += nbits;
        while (acc_cnt[lane] >= 32u) {
            if (!tt::try_vec_grow(lane_words[lane], lane_words[lane].size() + 1)) { oom = true; return; }
            lane_words[lane].push_back((uint32_t)acc_buf[lane]);
            acc_buf[lane] >>= 32;
            acc_cnt[lane] -= 32u;
        }
        if (!tt::try_vec_grow(ops, ops.size() + 1)) { oom = true; return; }
        ops.push_back(Consume{ (uint8_t)lane, (uint8_t)nbits });
    }

    void mark_refill()
    {
        if (oom) return;
        if (!tt::try_vec_grow(refill_marks, refill_marks.size() + 1)) { oom = true; return; }
        refill_marks.push_back((uint32_t)ops.size());
    }

    bool finish(std::vector<uint8_t> &out)
    {
        if (oom) return false;
        for (uint32_t s = 0; s < kNumStreams; s++) {
            if (acc_cnt[s] > 0) {
                if (!tt::try_vec_grow(lane_words[s], lane_words[s].size() + 1)) return false;
                lane_words[s].push_back((uint32_t)acc_buf[s]);
                acc_buf[s] = 0;
                acc_cnt[s] = 0;
            }
        }
        uint32_t sim_cnt[kNumStreams] = {};
        size_t lane_idx[kNumStreams] = {};
        std::vector<uint32_t> out_words;
        if (!try_vec_reserve(out_words, 64u)) return false;

        size_t mark_i = 0;
        auto do_refill = [&]() -> bool {
            for (uint32_t s = 0; s < kNumStreams; s++) {
                if (sim_cnt[s] <= 32u) {
                    uint32_t w = (lane_idx[s] < lane_words[s].size()) ? lane_words[s][lane_idx[s]++] : 0u;
                    if (!tt::try_vec_grow(out_words, out_words.size() + 1)) return false;
                    out_words.push_back(w);
                    sim_cnt[s] += 32u;
                }
            }
            return true;
        };

        for (size_t i = 0; i < ops.size(); i++) {
            while (mark_i < refill_marks.size() && refill_marks[mark_i] == i) {
                if (!do_refill()) return false;
                mark_i++;
            }
            if (sim_cnt[ops[i].lane] < ops[i].nbits) return false;
            sim_cnt[ops[i].lane] -= ops[i].nbits;
        }
        while (mark_i < refill_marks.size()) { if (!do_refill()) return false; mark_i++; }

        size_t out_bytes = 0;
        if (__builtin_mul_overflow(out_words.size(), (size_t)4u, &out_bytes) ||
            !try_vec_resize(out, out_bytes))
            return false;
        for (size_t i = 0; i < out_words.size(); i++) tt_wr32_le(out.data() + i * 4u, out_words[i]);
        return true;
    }
};

/* ---- Length-limited canonical Huffman encoder ---- */

struct HuffEnc {
    uint16_t code[288] = {}; /* LSB-first (bit-reversed) canonical codes */
    uint8_t  len[288]  = {};

    void build_from_lens(const uint8_t *lens, uint32_t n)
    {
        uint16_t count[kMaxCodeBits + 1] = {};
        uint32_t max_b = 0;
        for (uint32_t i = 0; i < n; i++) {
            len[i] = lens[i];
            if (lens[i]) { count[lens[i]]++; if (lens[i] > max_b) max_b = lens[i]; }
        }
        uint32_t next_code[kMaxCodeBits + 1] = {};
        uint32_t c = 0;
        for (uint32_t b = 1; b <= max_b; b++) {
            c = (c + count[b - 1u]) << 1;
            next_code[b] = c;
        }
        for (uint32_t i = 0; i < n; i++) {
            if (len[i]) code[i] = (uint16_t)reverse_bits(next_code[len[i]]++, len[i]);
            else code[i] = 0;
        }
    }

    static bool build_lengths(const uint32_t *freqs, uint32_t n, uint32_t max_bits, uint8_t *lens)
    {
        memset(lens, 0, n);
        struct Node { uint64_t freq; int32_t left, right; uint16_t sym; };
        std::vector<Node> nodes;
        if (!try_vec_reserve(nodes, (size_t)n * 2u)) return false;
        std::vector<int32_t> active;
        if (!try_vec_reserve(active, n)) return false;
        for (uint32_t i = 0; i < n; i++) {
            if (freqs[i]) {
                int32_t idx = (int32_t)nodes.size();
                nodes.push_back({ freqs[i], -1, -1, (uint16_t)i });
                active.push_back(idx);
            }
        }
        if (active.empty()) return true;
        if (active.size() == 1) { lens[nodes[active[0]].sym] = 1; return true; }

        auto cmp = [&](int32_t a, int32_t b) {
            if (nodes[a].freq != nodes[b].freq) return nodes[a].freq > nodes[b].freq;
            return a > b;
        };
        std::make_heap(active.begin(), active.end(), cmp);
        while (active.size() > 1) {
            std::pop_heap(active.begin(), active.end(), cmp);
            int32_t a = active.back(); active.pop_back();
            std::pop_heap(active.begin(), active.end(), cmp);
            int32_t b = active.back(); active.pop_back();
            int32_t p = (int32_t)nodes.size();
            nodes.push_back({ nodes[a].freq + nodes[b].freq, a, b, 0xFFFFu });
            active.push_back(p);
            std::push_heap(active.begin(), active.end(), cmp);
        }

        /* Compute depths iteratively */
        std::vector<std::pair<int32_t, uint32_t>> stack;
        if (!try_vec_reserve(stack, nodes.size())) return false;
        stack.push_back({ active[0], 0 });
        uint32_t bl_count[32] = {};
        uint32_t overflow = 0;
        while (!stack.empty()) {
            auto [u, d] = stack.back(); stack.pop_back();
            if (nodes[u].left < 0) {
                uint32_t cl = d;
                if (cl > max_bits) { cl = max_bits; overflow++; }
                lens[nodes[u].sym] = (uint8_t)cl;
                bl_count[cl]++;
            } else {
                stack.push_back({ nodes[u].left, d + 1 });
                stack.push_back({ nodes[u].right, d + 1 });
            }
        }
        if (overflow) {
            /* Restore Kraft equality after depth clamping */
            uint32_t kraft = 0;
            uint32_t target = 1u << max_bits;
            for (uint32_t b = 1; b <= max_bits; b++) kraft += bl_count[b] << (max_bits - b);
            /* Sort used symbols by ascending frequency so least-frequent symbols absorb length increases */
            std::vector<uint32_t> used;
            if (!try_vec_reserve(used, n)) return false;
            for (uint32_t i = 0; i < n; i++) if (lens[i]) used.push_back(i);
            std::sort(used.begin(), used.end(), [&](uint32_t a, uint32_t b) {
                if (freqs[a] != freqs[b]) return freqs[a] < freqs[b];
                return lens[a] > lens[b];
            });
            while (kraft > target) {
                for (uint32_t s : used) {
                    if (lens[s] < max_bits) {
                        uint32_t old_w = 1u << (max_bits - lens[s]);
                        lens[s]++;
                        kraft -= old_w >> 1;
                        if (kraft <= target) break;
                    }
                }
            }
            while (kraft < target) {
                bool changed = false;
                for (auto it = used.rbegin(); it != used.rend(); ++it) {
                    uint32_t s = *it;
                    if (lens[s] > 1) {
                        uint32_t add = 1u << (max_bits - lens[s]);
                        if (kraft + add <= target) {
                            lens[s]--;
                            kraft += add;
                            changed = true;
                            if (kraft == target) break;
                        }
                    }
                }
                if (!changed) break;
            }
        }
        return true;
    }
};

struct LzToken {
    uint16_t litlen;  /* 0..255 literal, 257..285 match length symbol */
    uint16_t len_ex;
    uint8_t  dist_sym;
    uint16_t dist_ex;
};

static inline void encode_len_sym(uint32_t mlen, uint16_t &sym, uint16_t &ex)
{
    if (mlen <= 257u) {
        for (uint32_t i = 0; i < 28u; i++) {
            uint32_t max_v = (uint32_t)kLenBase[i] + ((1u << kLenExtra[i]) - 1u);
            if (mlen <= max_v) { sym = (uint16_t)(257u + i); ex = (uint16_t)(mlen - kLenBase[i]); return; }
        }
    }
    /* Deflate64 sym 285: base 3 + 16 extra bits (3..65538) */
    sym = 285u;
    ex = (uint16_t)(mlen - 3u);
}

static inline void encode_dist_sym(uint32_t dist, uint8_t &sym, uint16_t &ex)
{
    for (uint32_t i = 0; i < kNumDistSyms; i++) {
        uint32_t max_v = kDistBase[i] + ((1u << kDistExtra[i]) - 1u);
        if (dist <= max_v) { sym = (uint8_t)i; ex = (uint16_t)(dist - kDistBase[i]); return; }
    }
    sym = 31u;
    ex = (uint16_t)(dist - kDistBase[31]);
}

static inline bool encode_stored_tile(const uint8_t *src, size_t n, std::vector<uint8_t> &out)
{
    std::unique_ptr<Stream32Writer> w(new (std::nothrow) Stream32Writer());
    if (!w) return false;
    size_t pos = 0;
    do {
        size_t chunk = n - pos;
        if (chunk > 65535u) chunk = 65535u;
        bool last = (pos + chunk == n);
        w->mark_refill();
        w->write_bits(0, last ? 1u : 0u, 3u); /* BFINAL | (BTYPE=0 << 1) */
        w->mark_refill();
        w->write_bits(0, (uint32_t)chunk, 16u);
        size_t rem = chunk;
        while (rem > 0) {
            w->mark_refill();
            size_t k = rem < kNumStreams ? rem : kNumStreams;
            for (size_t s = 0; s < k; s++) w->write_bits((uint32_t)s, src[pos++], 8u);
            rem -= k;
        }
    } while (pos < n);
    return w->finish(out);
}

static inline bool encode_dynamic_tile(const std::vector<LzToken> &toks, std::vector<uint8_t> &out)
{
    struct DynScratch {
        uint32_t ll_freq[kNumLitLenSyms] = {};
        uint32_t d_freq[kNumDistSyms] = {};
        HuffEnc cl_enc, ll_enc, d_enc;
        Stream32Writer w;
    };
    std::unique_ptr<DynScratch> sc(new (std::nothrow) DynScratch());
    if (!sc) return false;
    uint32_t (&ll_freq)[kNumLitLenSyms] = sc->ll_freq;
    uint32_t (&d_freq)[kNumDistSyms] = sc->d_freq;
    for (const auto &t : toks) {
        ll_freq[t.litlen]++;
        if (t.litlen > 256u) d_freq[t.dist_sym]++;
    }
    ll_freq[256] = 1; /* EOB */

    uint8_t ll_lens[kNumLitLenSyms] = {};
    uint8_t d_lens[kNumDistSyms] = {};
    if (!HuffEnc::build_lengths(ll_freq, kNumLitLenSyms, kMaxCodeBits, ll_lens) ||
        !HuffEnc::build_lengths(d_freq, kNumDistSyms, kMaxCodeBits, d_lens))
        return false;

    uint32_t nlit = kNumLitLenSyms;
    while (nlit > 257u && ll_lens[nlit - 1u] == 0) nlit--;
    uint32_t ndist = kNumDistSyms;
    while (ndist > 1u && d_lens[ndist - 1u] == 0) ndist--;

    /* RLE-encode combined code lengths */
    uint8_t combined[kNumLitLenSyms + kNumDistSyms];
    memcpy(combined, ll_lens, nlit);
    memcpy(combined + nlit, d_lens, ndist);
    uint32_t total = nlit + ndist;

    struct RleOp { uint8_t sym; uint8_t ex_bits; uint8_t ex_val; };
    std::vector<RleOp> rle;
    if (!try_vec_reserve(rle, total)) return false;
    uint32_t cl_freq[19] = {};
    for (uint32_t i = 0; i < total; ) {
        uint8_t v = combined[i];
        uint32_t run = 1;
        while (i + run < total && combined[i + run] == v) run++;
        if (v == 0) {
            while (run >= 11u) {
                uint32_t c = run > 138u ? 138u : run;
                rle.push_back({ 18, 7, (uint8_t)(c - 11u) });
                cl_freq[18]++;
                run -= c; i += c;
            }
            if (run >= 3u) {
                rle.push_back({ 17, 3, (uint8_t)(run - 3u) });
                cl_freq[17]++;
                i += run; run = 0;
            }
            while (run > 0) {
                rle.push_back({ 0, 0, 0 });
                cl_freq[0]++;
                run--; i++;
            }
        } else {
            rle.push_back({ v, 0, 0 });
            cl_freq[v]++;
            i++; run--;
            while (run >= 3u) {
                uint32_t c = run > 6u ? 6u : run;
                rle.push_back({ 16, 2, (uint8_t)(c - 3u) });
                cl_freq[16]++;
                run -= c; i += c;
            }
            while (run > 0) {
                rle.push_back({ v, 0, 0 });
                cl_freq[v]++;
                run--; i++;
            }
        }
    }

    uint8_t cl_lens[19] = {};
    if (!HuffEnc::build_lengths(cl_freq, 19, 7, cl_lens)) return false;
    uint32_t nclen = 19u;
    while (nclen > 4u && cl_lens[kClenOrder[nclen - 1u]] == 0) nclen--;

    HuffEnc &cl_enc = sc->cl_enc;
    HuffEnc &ll_enc = sc->ll_enc;
    HuffEnc &d_enc = sc->d_enc;
    cl_enc.build_from_lens(cl_lens, 19);
    ll_enc.build_from_lens(ll_lens, nlit);
    d_enc.build_from_lens(d_lens, ndist);

    Stream32Writer &w = sc->w;
    w.mark_refill();
    w.write_bits(0, 1u | (2u << 1), 3u); /* BFINAL=1, BTYPE=2 */
    w.mark_refill();
    w.write_bits(0, nlit - 257u, 5u);
    w.write_bits(0, ndist - 1u, 5u);
    w.write_bits(0, nclen - 4u, 4u);

    w.mark_refill();
    for (uint32_t i = 0; i < nclen; i++) w.write_bits(i, cl_lens[kClenOrder[i]], 3u);

    for (const auto &op : rle) {
        w.mark_refill();
        w.write_bits(0, cl_enc.code[op.sym], cl_enc.len[op.sym]);
        if (op.ex_bits) w.write_bits(0, op.ex_val, op.ex_bits);
    }

    /* Emit tokens in 32-lane groups, terminating with EOB (256) */
    size_t ti = 0;
    size_t ntoks = toks.size();
    bool eob_emitted = false;
    while (!eob_emitted) {
        w.mark_refill();
        uint32_t active = 0;
        bool any_match = false;
        size_t group_start = ti;
        for (uint32_t s = 0; s < kNumStreams; s++) {
            if (ti == ntoks) {
                w.write_bits(s, ll_enc.code[256], ll_enc.len[256]);
                eob_emitted = true;
                break;
            }
            const LzToken &t = toks[ti++];
            w.write_bits(s, ll_enc.code[t.litlen], ll_enc.len[t.litlen]);
            if (t.litlen > 256u) {
                uint32_t exb = kLenExtra[t.litlen - 257u];
                if (exb) w.write_bits(s, t.len_ex, exb);
                any_match = true;
            }
            active++;
        }
        if (any_match) {
            w.mark_refill();
            for (uint32_t s = 0; s < active; s++) {
                const LzToken &t = toks[group_start + s];
                if (t.litlen <= 256u) continue;
                w.write_bits(s, d_enc.code[t.dist_sym], d_enc.len[t.dist_sym]);
                uint32_t exb = kDistExtra[t.dist_sym];
                if (exb) w.write_bits(s, t.dist_ex, exb);
            }
        }
    }
    return w.finish(out);
}

static inline bool compress_tile(const uint8_t *src, size_t n, int32_t level, std::vector<uint8_t> &out)
{
    if (n == 0) return encode_stored_tile(src, 0, out);

    /* Fast hash-chain LZ77 over the 64 KiB tile */
    constexpr uint32_t kHashBits = 12u;
    constexpr uint32_t kHashSize = 1u << kHashBits;
    std::unique_ptr<int32_t[]> head(new (std::nothrow) int32_t[kHashSize]);
    std::unique_ptr<int32_t[]> prev(new (std::nothrow) int32_t[n]);
    if (!head || !prev) return false;
    memset(head.get(), -1, kHashSize * sizeof(int32_t));
    memset(prev.get(), -1, n * sizeof(int32_t));

    uint32_t max_chain = (level == 1 /* FASTEST */) ? 4u : (level == 2 /* BEST_RATIO */) ? 48u : 16u;
    auto hash3 = [](const uint8_t *p) -> uint32_t {
        uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
        return (v * 2654435761u) >> (32u - kHashBits);
    };

    std::vector<LzToken> toks;
    if (!try_vec_reserve(toks, n / 2u + 16u)) return false;

    size_t pos = 0;
    while (pos < n) {
        uint32_t best_len = 0;
        uint32_t best_dist = 0;
        if (pos + 3 <= n) {
            uint32_t h = hash3(src + pos);
            int32_t cand = head[h];
            prev[pos] = cand;
            head[h] = (int32_t)pos;
            uint32_t steps = max_chain;
            size_t max_len = n - pos;
            while (cand >= 0 && steps--) {
                size_t cpos = (size_t)cand;
                size_t dist = pos - cpos;
                if (dist > kDefaultTileSize) break;
                if (best_len < 3u || src[cpos + best_len] == src[pos + best_len]) {
                    size_t ml = 0;
                    while (ml < max_len && src[cpos + ml] == src[pos + ml]) ml++;
                    if (ml >= 3u && ml > best_len) {
                        best_len = (uint32_t)ml;
                        best_dist = (uint32_t)dist;
                        if (best_len >= 258u || pos + best_len == n) break;
                    }
                }
                cand = prev[cpos];
            }
        }
        if (best_len >= 3u) {
            LzToken t = {};
            encode_len_sym(best_len, t.litlen, t.len_ex);
            encode_dist_sym(best_dist, t.dist_sym, t.dist_ex);
            if (!tt::try_vec_grow(toks, toks.size() + 1)) return false;
            toks.push_back(t);
            /* Insert intermediate positions into hash chains for better matches */
            size_t end = pos + best_len;
            size_t lim = (end > 2) ? (end - 2) : 0;
            size_t step_ins = best_len > 32u ? 4u : 1u;
            for (size_t p = pos + 1; p < lim; p += step_ins) {
                uint32_t h = hash3(src + p);
                prev[p] = head[h];
                head[h] = (int32_t)p;
            }
            pos = end;
        } else {
            if (!tt::try_vec_grow(toks, toks.size() + 1)) return false;
            toks.push_back(LzToken{ src[pos], 0, 0, 0 });
            pos++;
        }
    }

    std::vector<uint8_t> dyn_out;
    bool dyn_ok = encode_dynamic_tile(toks, dyn_out);
    if (dyn_ok && dyn_out.size() <= n) {
        out.swap(dyn_out);
        return true;
    }
    std::vector<uint8_t> st_out;
    if (!encode_stored_tile(src, n, st_out)) return false;
    if (dyn_ok && dyn_out.size() < st_out.size()) out.swap(dyn_out);
    else out.swap(st_out);
    return true;
}

/* ---- Public TileStream API ---- */

static inline size_t compress_bound(size_t uncompressed_size)
{
    if (uncompressed_size == 0) return 8u;
    size_t num_tiles = (uncompressed_size - 1u) / kDefaultTileSize + 1u;
    if (num_tiles > 65535u) return 0u;
    /* Worst-case stored tile: header + 32-stream initial words + raw bytes + padding */
    size_t overhead = 8u + num_tiles * (4u + 384u);
    if (uncompressed_size > SIZE_MAX - overhead) return 0u;
    return uncompressed_size + overhead;
}

static inline bool parse_header(const uint8_t *src, size_t src_size,
                                uint16_t &num_tiles, uint32_t &tile_size, uint32_t &last_tile_size,
                                size_t &uncompressed_size)
{
    if (!src || src_size < 8u) return false;
    if (src[0] != kId || src[1] != kMagic) return false;
    num_tiles = tt_rd16_le(src + 2);
    uint32_t flags = tt_rd32_le(src + 4);
    uint32_t idx = flags & 3u;
    last_tile_size = (flags >> 2) & 0x3FFFFu;
    uint32_t reserved = (flags >> 20) & 0xFFFu;
    if (reserved != 0) return false;
    tile_size = 32768u << idx;
    if (last_tile_size > tile_size) return false;
    if (num_tiles == 0) {
        if (last_tile_size != 0) return false;
        uncompressed_size = 0;
        return true;
    }
    size_t hdr_bytes = 8u + (size_t)num_tiles * 4u;
    if (hdr_bytes > src_size) return false;
    size_t full_tiles = (size_t)(num_tiles - 1u);
    size_t tail = last_tile_size ? (size_t)last_tile_size : (size_t)tile_size;
    if (full_tiles > (SIZE_MAX - tail) / tile_size) return false;
    uncompressed_size = full_tiles * (size_t)tile_size + tail;
    return true;
}

static inline bool compress(const uint8_t *src, size_t src_size, int32_t level,
                            uint8_t *dst, size_t dst_cap, size_t *out_size)
{
    if (!out_size) return false;
    *out_size = 0;
    if (src_size == 0) {
        if (!dst || dst_cap < 8u) return false;
        dst[0] = kId;
        dst[1] = kMagic;
        tt_wr16_le(dst + 2, 0);
        tt_wr32_le(dst + 4, kDefaultTileIdx);
        *out_size = 8u;
        return true;
    }
    if (!src || !dst) return false;
    size_t ntiles = (src_size - 1u) / kDefaultTileSize + 1u;
    if (ntiles > 65535u) return false;

    size_t data_base = 8u + ntiles * 4u;
    if (data_base > dst_cap) return false;

    std::unique_ptr<uint32_t[]> offsets(new (std::nothrow) uint32_t[ntiles]());
    if (!offsets) return false;
    size_t write_pos = data_base;
    std::vector<uint8_t> tile_buf;
    for (size_t i = 0; i < ntiles; i++) {
        size_t off = i * kDefaultTileSize;
        size_t tlen = (src_size - off < kDefaultTileSize) ? (src_size - off) : kDefaultTileSize;
        tile_buf.clear();
        if (!compress_tile(src + off, tlen, level, tile_buf)) return false;
        if (tile_buf.size() > dst_cap - write_pos) return false;
        if (tile_buf.size() > UINT32_MAX) return false;
        if (i > 0) {
            size_t rel = write_pos - data_base;
            if (rel > UINT32_MAX) return false;
            offsets[i] = (uint32_t)rel;
        }
        if (i + 1 == ntiles) offsets[0] = (uint32_t)tile_buf.size();
        memcpy(dst + write_pos, tile_buf.data(), tile_buf.size());
        write_pos += tile_buf.size();
    }

    uint32_t last_sz = (uint32_t)(src_size % kDefaultTileSize);
    uint32_t flags = kDefaultTileIdx | (last_sz << 2);
    dst[0] = kId;
    dst[1] = kMagic;
    tt_wr16_le(dst + 2, (uint16_t)ntiles);
    tt_wr32_le(dst + 4, flags);
    for (size_t i = 0; i < ntiles; i++) tt_wr32_le(dst + 8u + i * 4u, offsets[i]);
    *out_size = write_pos;
    return true;
}

struct DecompPool;

/* Heap-allocated refcounted batch jointly owned by caller and dispatched pool workers so
 * at_end=true unwind cancels/releases in O(1) without blocking or dereferencing popped stack. */
struct DecompBatch {
    DecompPool *pool = nullptr;
    DecompScratch *caller_sc = nullptr;
    uint32_t refs = 1u;
    uint32_t remaining = 0u;
    uint32_t abandoned = 0u;
    uint32_t ok = 1u;
    uint32_t inline_offsets[64]{};
    uint32_t *heap_offsets = nullptr;
    uint8_t *owned_src = nullptr;
    uint8_t *owned_dst = nullptr;
    void (*buf_free)(void *) = nullptr;
    DecompBatch *next_retired = nullptr;

    uint32_t *offsets_ptr() { return heap_offsets ? heap_offsets : inline_offsets; }
};

struct MtTileJob {
    const uint8_t *src_data;
    size_t data_size;
    const uint32_t *offsets;
    uint16_t num_tiles;
    uint32_t tile_size;
    uint32_t last_tile_size;
    uint8_t *dst;
    uint32_t first_tile;
    uint32_t end_tile;
    const uint32_t *abandoned;
    DecompBatch *batch;
    bool ok;
};

static inline void mt_tile_worker_run(MtTileJob *j, DecompScratch &sc)
{
    j->ok = true;
    for (uint32_t i = j->first_tile; i < j->end_tile; i++) {
        if (j->abandoned && __atomic_load_n(j->abandoned, __ATOMIC_ACQUIRE)) {
            j->ok = false;
            return;
        }
        size_t t_start = (i == 0) ? 0u : (size_t)j->offsets[i];
        size_t t_len = (i + 1u < j->num_tiles) ? ((size_t)j->offsets[i + 1u] - t_start) : (size_t)j->offsets[0];
        size_t u_len = (i + 1u < j->num_tiles) ? (size_t)j->tile_size
                                               : (j->last_tile_size ? (size_t)j->last_tile_size : (size_t)j->tile_size);
        if (!decompress_tile(j->src_data + t_start, t_len, j->dst + (size_t)i * j->tile_size, u_len, sc)) {
            j->ok = false;
            return;
        }
    }
}

inline constexpr unsigned BATCH_POOL_CAP = 64;
inline DecompBatch *g_batch_pool[BATCH_POOL_CAP] = {};
inline int32_t g_batch_pool_n = 0;
inline uint32_t g_batch_pool_hint = 0;

inline DecompBatch *batch_pool_try_pop()
{
    if (__atomic_load_n(&g_batch_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_batch_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < BATCH_POOL_CAP; i++) {
        unsigned idx = (start + i) & (BATCH_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_batch_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (DecompBatch *b = __atomic_exchange_n(&g_batch_pool[idx], (DecompBatch *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_batch_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_batch_pool_hint, idx, __ATOMIC_RELAXED);
            return b;
        }
    }
    return nullptr;
}

inline bool batch_pool_try_push(DecompBatch *b)
{
    if (!b || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_batch_pool_n, __ATOMIC_RELAXED) >= (int32_t)BATCH_POOL_CAP) return false;
    b->pool = nullptr;
    b->caller_sc = nullptr;
    b->refs = 1u;
    b->remaining = 0u;
    b->abandoned = 0u;
    b->ok = 1u;
    b->heap_offsets = nullptr;
    b->owned_src = nullptr;
    b->owned_dst = nullptr;
    b->buf_free = nullptr;
    b->next_retired = nullptr;
    unsigned start = __atomic_load_n(&g_batch_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < BATCH_POOL_CAP; i++) {
        unsigned idx = (start + i) & (BATCH_POOL_CAP - 1u);
        if (__atomic_load_n(&g_batch_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        DecompBatch *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_batch_pool[idx], &exp, b, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_batch_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_batch_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

inline DecompBatch *g_retired_batches = nullptr;
inline void drain_retired_batches(void);
inline tt_retire_drain_hook g_retire_hook = { drain_retired_batches, nullptr, 0u, 0u };

inline void batch_retire_push_list(DecompBatch *list)
{
    if (!list) return;
    DecompBatch *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    DecompBatch *h = __atomic_load_n(&g_retired_batches, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_batches, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_retire_hook);
}

inline void batch_destroy(DecompBatch *b);

inline void batch_release(DecompBatch *b)
{
    if (!b) return;
    if (__atomic_sub_fetch(&b->refs, 1u, __ATOMIC_ACQ_REL) != 0u) return;
    if (tt_unwind_ending || tt_nosuspend) {
        b->next_retired = nullptr;
        batch_retire_push_list(b);
        return;
    }
    batch_destroy(b);
}

inline void batch_abandon(void *p)
{
    auto *b = static_cast<DecompBatch *>(p);
    if (!b) return;
    __atomic_store_n(&b->abandoned, 1u, __ATOMIC_RELEASE);
    batch_release(b);
}

inline void drain_retired_batches(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retired_batches, __ATOMIC_RELAXED) == nullptr, 1))
        return;
    if (tt_unwind_ending || tt_nosuspend || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_retire_hook);
        return;
    }
    tt::UnwindUndo repush((void *)nullptr,
        [](void *p) { batch_retire_push_list(static_cast<DecompBatch *>(p)); },
        /*at_end=*/true);
    DecompBatch *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_batches, (DecompBatch *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        DecompBatch *b = list;
        DecompBatch *nxt = b->next_retired;
        {
            tt::NoStop ns;
            repush.held(nxt);
            b->next_retired = nullptr;
        }
        list = nxt;
        batch_destroy(b);
    }
    repush.end();
}

/* Lazy persistent GDeflate worker pool (scales dynamically to CPU count, no artificial 4-thread cap)
 * + bounded DecompScratch cache. Each worker owns a single reusable DecompScratch across tiles and requests.
 * State bit 31 = stop. */
struct DecompPool {
    static constexpr uint32_t kStateStop  = 0x80000000u;

    struct Worker {
        pthread_t th{};
        uint32_t state = 0;   /* low bits: 0=idle, 4=claiming, 1=ready; bit 31=stop */
        bool started = false;
        MtTileJob job{};
    };

    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::unique_ptr<Worker>> slots;
    std::vector<DecompScratch *> scratch_free;
    DWORD owner_pid = 0;
    bool shutting_down = false;

    DecompPool() { tt_retire_drain_register(&g_retire_hook); }

    static inline std::atomic<uint32_t> g_hw_threads{ 0u };

    static __attribute__((noinline, cold)) uint32_t hw_threads_slow()
    {
        long c = sysconf(_SC_NPROCESSORS_ONLN);
        uint32_t n = c > 1 ? (uint32_t)c : 1u;
        g_hw_threads.store(n, std::memory_order_release);
        return n;
    }

    static inline uint32_t hw_threads()
    {
        uint32_t n = g_hw_threads.load(std::memory_order_acquire);
        return __builtin_expect(n != 0u, 1) ? n : hw_threads_slow();
    }

    static void *worker_main(void *arg)
    {
        Worker *w = (Worker *)arg;
        std::unique_ptr<DecompScratch> sc(new (std::nothrow) DecompScratch);
        for (;;) {
            uint32_t s = __atomic_load_n(&w->state, __ATOMIC_ACQUIRE);
            if ((s & 0x7fffffffu) == 1u) {
                MtTileJob job = w->job;
                w->job.batch = nullptr;
                DecompBatch *batch = job.batch;
                if (sc) mt_tile_worker_run(&job, *sc);
                else job.ok = false;
                if (batch && !job.ok) __atomic_store_n(&batch->ok, 0u, __ATOMIC_RELEASE);
                uint32_t cur = __atomic_load_n(&w->state, __ATOMIC_RELAXED);
                while (!__atomic_compare_exchange_n(&w->state, &cur, cur & kStateStop, true,
                                                    __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
                if (batch) {
                    if (__atomic_sub_fetch(&batch->remaining, 1u, __ATOMIC_ACQ_REL) == 0u)
                        tt_futex_wake(&batch->remaining, 1);
                    batch_release(batch);
                }
                continue;
            }
            if (s & kStateStop) return nullptr;
            tt_futex_wait(&w->state, s, nullptr);
        }
    }

    void shutdown()
    {
        DWORD opid = __atomic_load_n(&owner_pid, __ATOMIC_ACQUIRE);
        if (opid != 0 && opid != tt_self_pid()) return;
        {
            tt::SysvScopedLock lk(mu);
            __atomic_store_n(&shutting_down, true, __ATOMIC_RELEASE);
            for (auto &wp : slots) {
                if (wp && wp->started) {
                    __atomic_or_fetch(&wp->state, kStateStop, __ATOMIC_ACQ_REL);
                    tt_futex_wake(&wp->state, 1);
                }
            }
            for (DecompScratch *sc : scratch_free) delete sc;
            scratch_free.clear();
        }
        /* shutting_down == true makes slots immutable for the rest of teardown. */
        for (auto &wp : slots) {
            if (wp && wp->started) {
                wp->started = false;
                pthread_join(wp->th, nullptr);
            }
        }
        for (DecompBatch *b = __atomic_exchange_n(&g_retired_batches, (DecompBatch *)nullptr, __ATOMIC_ACQ_REL); b; ) {
            DecompBatch *nxt = b->next_retired;
            b->next_retired = nullptr;
            batch_destroy(b);
            b = nxt;
        }
        for (unsigned i = 0; i < BATCH_POOL_CAP; i++) {
            if (DecompBatch *b = __atomic_exchange_n(&g_batch_pool[i], (DecompBatch *)nullptr, __ATOMIC_ACQ_REL)) {
                __atomic_sub_fetch(&g_batch_pool_n, 1, __ATOMIC_RELEASE);
                delete b;
            }
        }
    }

    /* Host-only non-blocking destructor (process-lifetime singleton uses immortal storage; call shutdown() explicitly). */
    ~DecompPool() = default;

    DecompScratch *acquire_scratch()
    {
        DecompScratch *sc = nullptr;
        DWORD opid = __atomic_load_n(&owner_pid, __ATOMIC_ACQUIRE);
        if (opid == 0 || opid == tt_self_pid()) {
            tt::SysvScopedLock lk(mu);
            if (!shutting_down && !scratch_free.empty()) {
                sc = scratch_free.back();
                scratch_free.pop_back();
            }
        }
        return sc ? sc : new (std::nothrow) DecompScratch;
    }

    void release_scratch(DecompScratch *sc)
    {
        if (!sc) return;
        DWORD opid = __atomic_load_n(&owner_pid, __ATOMIC_ACQUIRE);
        if (opid == 0 || opid == tt_self_pid()) {
            tt::SysvScopedLock lk(mu);
            uint32_t max_sc = hw_threads();
            if (!shutting_down && scratch_free.size() < max_sc &&
                tt::try_vec_grow(scratch_free, scratch_free.size() + 1u)) {
                scratch_free.push_back(sc);
                return;
            }
        }
        delete sc;
    }

    /* Try to claim a persistent worker slot for job j; returns true if dispatched, false -> caller runs inline. */
    bool try_dispatch(const MtTileJob &j, DecompBatch *batch, uint32_t max_workers)
    {
        if (!batch || max_workers == 0u) return false;
        DWORD pid = tt_self_pid();
        DWORD opid = __atomic_load_n(&owner_pid, __ATOMIC_ACQUIRE);
        if (opid != 0 && opid != pid) return false;
        tt::SysvScopedLock lk(mu);
        if (shutting_down) return false;
        opid = __atomic_load_n(&owner_pid, __ATOMIC_RELAXED);
        if (opid == 0) __atomic_store_n(&owner_pid, pid, __ATOMIC_RELEASE);
        else if (opid != pid) return false;
        Worker *claimed = nullptr;
        for (auto &wp : slots) {
            if (!wp) continue;
            uint32_t z = 0u;
            if (!__atomic_compare_exchange_n(&wp->state, &z, 4u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
            if (!wp->started) {
                if (pthread_create(&wp->th, nullptr, worker_main, wp.get()) != 0) {
                    __atomic_store_n(&wp->state, 0u, __ATOMIC_RELEASE);
                    continue;
                }
                wp->started = true;
            }
            claimed = wp.get();
            break;
        }
        if (!claimed && slots.size() < max_workers) {
            if (tt::try_vec_grow(slots, slots.size() + 1u)) {
                std::unique_ptr<Worker> nw(new (std::nothrow) Worker());
                if (nw) {
                    nw->state = 4u;
                    if (pthread_create(&nw->th, nullptr, worker_main, nw.get()) == 0) {
                        nw->started = true;
                        claimed = nw.get();
                        slots.push_back(std::move(nw));
                    }
                }
            }
        }
        if (!claimed) return false;
        claimed->job = j;
        claimed->job.batch = batch;
        claimed->job.abandoned = &batch->abandoned;
        __atomic_add_fetch(&batch->refs, 1u, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&batch->remaining, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&claimed->state, 1u, __ATOMIC_RELEASE);
        tt_futex_wake(&claimed->state, 1);
        return true;
    }
};

inline void batch_destroy(DecompBatch *b)
{
    if (!b) return;
    DecompPool *p = b->pool;
    if (b->caller_sc) {
        if (p) p->release_scratch(b->caller_sc);
        else delete b->caller_sc;
        b->caller_sc = nullptr;
    }
    if (b->heap_offsets) {
        delete[] b->heap_offsets;
        b->heap_offsets = nullptr;
    }
    if (b->owned_src && b->buf_free) {
        b->buf_free(b->owned_src);
        b->owned_src = nullptr;
    }
    if (b->owned_dst && b->buf_free) {
        b->buf_free(b->owned_dst);
        b->owned_dst = nullptr;
    }
    bool allow_pool = !(p && __atomic_load_n(&p->shutting_down, __ATOMIC_ACQUIRE));
    if (allow_pool && batch_pool_try_push(b)) return;
    delete b;
}

inline DecompPool &decomp_pool()
{
    alignas(DecompPool) static unsigned char storage[sizeof(DecompPool)];
    static std::atomic<DecompPool *> g_pool{ nullptr };
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    DecompPool *p = g_pool.load(std::memory_order_acquire);
    if (__builtin_expect(!p, 0)) {
        pthread_once(&once, []() {
            DecompPool *inst = new (storage) DecompPool();
            g_pool.store(inst, std::memory_order_release);
        });
        p = g_pool.load(std::memory_order_acquire);
    }
    return *p;
}

static inline bool decompress(const uint8_t *src, size_t src_size,
                              uint8_t *dst, size_t dst_cap, size_t *out_size,
                              uint32_t max_threads = 1,
                              uint8_t **owned_src = nullptr, uint8_t **owned_dst = nullptr,
                              void (*buf_free)(void *) = nullptr)
{
    if (out_size) *out_size = 0;
    uint16_t num_tiles = 0;
    uint32_t tile_size = 0, last_tile_size = 0;
    size_t uncomp_size = 0;
    if (!parse_header(src, src_size, num_tiles, tile_size, last_tile_size, uncomp_size)) return false;
    if (uncomp_size > dst_cap) return false;
    if (num_tiles == 0) {
        if (out_size) *out_size = 0;
        return true;
    }
    if (!dst) return false;

    size_t data_base = 8u + (size_t)num_tiles * 4u;
    size_t data_size = src_size - data_base;

    /* Validate all tile boundaries up front (overflow-safe) before allocating pool/batch state. */
    uint32_t last_len = tt_rd32_le(src + 8u);
    for (uint32_t i = 0; i < num_tiles; i++) {
        size_t t_start = (i == 0) ? 0u : (size_t)tt_rd32_le(src + 8u + (size_t)i * 4u);
        if (t_start > data_size) return false;
        size_t t_len = 0;
        if (i + 1u < num_tiles) {
            size_t next_off = (size_t)tt_rd32_le(src + 8u + (size_t)(i + 1u) * 4u);
            if (next_off < t_start || next_off > data_size) return false;
            t_len = next_off - t_start;
        } else {
            t_len = (size_t)last_len;
            if (t_len > data_size - t_start) return false;
        }
        if (t_len == 0) return false;
    }

    DecompPool &pool = decomp_pool();
    const uint8_t *src_data = src + data_base;
    const uint32_t hw = DecompPool::hw_threads();
    uint32_t nthreads = (max_threads > 1u && num_tiles >= 8u)
        ? std::min<uint32_t>(max_threads, std::min<uint32_t>(hw, (uint32_t)num_tiles))
        : 1u;
    bool has_owned = (owned_src && *owned_src) || (owned_dst && *owned_dst);

    if (nthreads <= 1u && !has_owned) {
        uint32_t stack_offsets[256];
        std::unique_ptr<uint32_t[]> heap_offsets;
        uint32_t *offsets = stack_offsets;
        if (num_tiles > 256u) {
            heap_offsets.reset(new (std::nothrow) uint32_t[num_tiles]);
            if (!heap_offsets) return false;
            offsets = heap_offsets.get();
        }
        for (uint32_t i = 0; i < num_tiles; i++) offsets[i] = tt_rd32_le(src + 8u + (size_t)i * 4u);
        struct ScratchGuard {
            DecompPool &p;
            DecompScratch *sc;
            ~ScratchGuard() { p.release_scratch(sc); }
        } sg{ pool, pool.acquire_scratch() };
        if (!sg.sc) return false;
        MtTileJob j = { src_data, data_size, offsets, num_tiles, tile_size, last_tile_size, dst, 0, num_tiles, nullptr, nullptr, true };
        mt_tile_worker_run(&j, *sg.sc);
        if (!j.ok) return false;
        if (out_size) *out_size = uncomp_size;
        return true;
    }

    drain_retired_batches();
    tt::UnwindUndo batch_u((void *)nullptr, batch_abandon, /*at_end=*/true);
    DecompBatch *batch = nullptr;
    {
        tt::NoStop ns;
        batch = batch_pool_try_pop();
        if (!batch) batch = new (std::nothrow) DecompBatch{};
        if (batch) {
            batch->pool = &pool;
            batch->caller_sc = nullptr;
            batch->refs = 1u;
            batch->remaining = 0u;
            batch->abandoned = 0u;
            batch->ok = 1u;
            batch->heap_offsets = nullptr;
            batch->owned_src = nullptr;
            batch->owned_dst = nullptr;
            batch->buf_free = nullptr;
            batch->next_retired = nullptr;
            if (num_tiles > 64u) {
                batch->heap_offsets = new (std::nothrow) uint32_t[num_tiles];
                if (!batch->heap_offsets) {
                    if (!batch_pool_try_push(batch)) delete batch;
                    batch = nullptr;
                }
            }
            if (batch) {
                batch->caller_sc = pool.acquire_scratch();
                if (!batch->caller_sc) {
                    delete[] batch->heap_offsets;
                    batch->heap_offsets = nullptr;
                    if (!batch_pool_try_push(batch)) delete batch;
                    batch = nullptr;
                }
            }
            if (batch) {
                if (owned_src) { batch->owned_src = *owned_src; *owned_src = nullptr; }
                if (owned_dst) { batch->owned_dst = *owned_dst; *owned_dst = nullptr; }
                batch->buf_free = buf_free;
                batch_u.held(batch);
            }
        }
    }
    if (!batch) return false;

    uint32_t *offsets = batch->offsets_ptr();
    for (uint32_t i = 0; i < num_tiles; i++) offsets[i] = tt_rd32_le(src + 8u + (size_t)i * 4u);

    bool all_ok = true;
    if (nthreads <= 1u) {
        MtTileJob j = { src_data, data_size, offsets, num_tiles, tile_size, last_tile_size, dst, 0, num_tiles, &batch->abandoned, nullptr, true };
        mt_tile_worker_run(&j, *batch->caller_sc);
        all_ok = j.ok;
    } else {
        static constexpr uint32_t kJobSbo = 32u;
        MtTileJob sbo_jobs[kJobSbo];
        bool sbo_dispatched[kJobSbo]{};
        std::unique_ptr<MtTileJob[]> heap_jobs;
        std::unique_ptr<bool[]> heap_dispatched;
        MtTileJob *jobs = sbo_jobs;
        bool *dispatched = sbo_dispatched;
        if (nthreads > kJobSbo) {
            heap_jobs.reset(new (std::nothrow) MtTileJob[nthreads]);
            heap_dispatched.reset(new (std::nothrow) bool[nthreads]());
            if (!heap_jobs || !heap_dispatched) {
                nthreads = kJobSbo;
                jobs = sbo_jobs;
                dispatched = sbo_dispatched;
            } else {
                jobs = heap_jobs.get();
                dispatched = heap_dispatched.get();
            }
        }
        uint32_t per = (num_tiles + nthreads - 1u) / nthreads;
        uint32_t actual = 0;
        for (uint32_t t = 0; t < nthreads; t++) {
            uint32_t lo = t * per;
            if (lo >= num_tiles) break;
            uint32_t hi = (lo + per < num_tiles) ? (lo + per) : num_tiles;
            jobs[t] = { src_data, data_size, offsets, num_tiles, tile_size, last_tile_size, dst, lo, hi, &batch->abandoned, nullptr, false };
            dispatched[t] = false;
            actual++;
        }
        const uint32_t max_workers = hw > 1u ? hw - 1u : 0u;
        for (uint32_t t = 1; t < actual; t++) {
            dispatched[t] = pool.try_dispatch(jobs[t], batch, max_workers);
        }
        mt_tile_worker_run(&jobs[0], *batch->caller_sc);
        for (uint32_t t = 1; t < actual; t++) {
            if (!dispatched[t]) mt_tile_worker_run(&jobs[t], *batch->caller_sc);
        }
        uint32_t rem;
        while ((rem = __atomic_load_n(&batch->remaining, __ATOMIC_ACQUIRE)) != 0u)
            tt_futex_wait(&batch->remaining, rem, nullptr);
        all_ok = jobs[0].ok && (__atomic_load_n(&batch->ok, __ATOMIC_ACQUIRE) != 0u);
        for (uint32_t t = 1; t < actual; t++) if (!dispatched[t] && !jobs[t].ok) all_ok = false;
    }

    uint8_t *ret_dst = nullptr;
    bool last = false;
    {
        tt::NoStop ns;
        if (all_ok && owned_dst) {
            ret_dst = batch->owned_dst;
            batch->owned_dst = nullptr;
        }
        batch_u.end();
        last = (__atomic_sub_fetch(&batch->refs, 1u, __ATOMIC_ACQ_REL) == 0u);
    }
    if (last) batch_destroy(batch);
    if (owned_dst) *owned_dst = ret_dst;
    if (!all_ok) return false;
    if (out_size) *out_size = uncomp_size;
    return true;
}

} // namespace tt_gdeflate
