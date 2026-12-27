/*
 * LZX decompression as cabinets use it ([MS-CAB], "LZX DELTA Compression and Decompression" for the
 * bitstream): the folders of Microsoft's older installers (the VC++ 2005-2010 redistributables' MSI
 * cabinets among them) are LZX with a 2 MiB window.
 *
 * The stream is one LZ77 history over the whole folder, cut into frames of 32768 output bytes; a
 * cabinet stores one frame per CFDATA block and the bitstream starts on a fresh 16-bit word in each.
 * Bits come from little-endian 16-bit words, most significant bit first. The first frame begins with
 * the E8 preprocessing header; then blocks follow, which may span frames:
 *   verbatim      Huffman-coded literals and matches (main tree: 256 literals + 8 length headers per
 *                 position slot; length tree for match lengths >= 9), offset bits read verbatim
 *   aligned       the same, the low three offset bits through the aligned-offset tree
 *   uncompressed  the three repeated offsets and raw bytes
 * Tree code lengths are sent as differences to the previous block's lengths through a 20-symbol
 * pre-tree. Matches name a position slot (base + extra bits) or one of the three most recent
 * offsets (R0-R2). After decompression each frame's x86 CALL targets (E8) are turned back from
 * absolute to relative when the header gave a file size.
 */
#include "cab.h"
#include <algorithm>
#include <new>

namespace {
constexpr int NUM_CHARS = 256, PRETREE_SYMS = 20, ALIGNED_SYMS = 8, LENGTH_SYMS = 249, MAX_SLOTS = 50;
constexpr int MAIN_MAX = NUM_CHARS + MAX_SLOTS * 8;
constexpr uint32_t FRAME = 32768;

struct Tree {
    std::vector<uint16_t> table;   /* code prefix of `bits` bits -> symbol */
    int bits = 0;
    bool empty = true;
    /* canonical codes from the lengths: shorter first, then by symbol; false when the lengths do
     * not describe a complete code (all zero is an unused tree) */
    bool build(const uint8_t *len, int n)
    {
        int maxl = 0;
        for (int i = 0; i < n; i++) maxl = std::max<int>(maxl, len[i]);
        empty = maxl == 0;
        if (empty) { bits = 0; return true; }
        if (maxl > 16) { empty = true; bits = 0; table.clear(); return false; }
        bits = maxl;   /* after the checks: bits and the table's size always agree */
        table.assign((size_t)1 << maxl, 0);
        uint32_t pos = 0, full = 1u << maxl;
        for (int l = 1; l <= maxl; l++)
            for (int s = 0; s < n; s++) {
                if (len[s] != l) continue;
                uint32_t span = 1u << (maxl - l);
                if (pos + span > full) return false;   /* over-subscribed */
                std::fill(table.begin() + pos, table.begin() + pos + span, (uint16_t)s);
                pos += span;
            }
        return pos == full;
    }
};

struct Bits {
    const uint8_t *in, *p, *end;
    uint32_t buf = 0;
    int n = 0;
    int pad = 0;   /* 16-bit words taken from beyond the end (zeros): a frame's last symbol may look ahead */
    bool odd_tail = false; /* last real word was a 1-byte odd tail (end - p == 1) */
    Bits(const uint8_t *d, size_t len) : in(d), p(d), end(d + len) {}
    void need(int k)
    {
        while (n < k) {
            uint32_t w = 0;
            if (end - p >= 2) { w = (uint32_t)(p[0] | p[1] << 8); p += 2; }
            else if (end - p == 1) { w = p[0]; p = end; odd_tail = true; }
            else pad++;
            buf |= w << (16 - n);
            n += 16;
        }
    }
    uint32_t peek(int k) { need(k); return k ? buf >> (32 - k) : 0; }
    void drop(int k) { buf <<= k; n -= k; }
    uint32_t get(int k) { if (!k) return 0; uint32_t v = peek(k); drop(k); return v; }
    /* back to bytes: unread whole words are given back */
    void to_bytes(bool skip_word_if_aligned)
    {
        int whole = n / 16, rem = n % 16;
        while (whole > 0 && pad > 0) { whole--; pad--; }   /* words from beyond the end were never there */
        if (whole > 0) {
            size_t back = (size_t)(2 * whole - (odd_tail ? 1 : 0));
            size_t avail = (size_t)(p - in);
            p -= back <= avail ? back : avail;
        }
        if (!rem && skip_word_if_aligned) p = (end - p >= 2) ? p + 2 : end;
        n = 0; buf = 0; pad = 0; odd_tail = false;
    }
};
} // namespace

struct tt_lzx::state {
    bool bad = false;   /* a frame failed */
    std::vector<uint8_t> win;
    uint32_t wsize = 0, wpos = 0;
    uint32_t R0 = 1, R1 = 1, R2 = 1;
    int main_n = 0;
    uint8_t main_len[MAIN_MAX] = {}, len_len[LENGTH_SYMS] = {}, aligned_len[ALIGNED_SYMS] = {};
    Tree main, length, aligned;
    int block_type = 0;
    uint32_t block_size = 0, block_left = 0;
    uint32_t pend_len = 0, pend_off = 0;   /* the rest of a match that reached the end of its frame */
    bool header_read = false;
    uint32_t intel_size = 0, frames = 0;
    int32_t intel_pos = 0;
    uint8_t extra_bits[MAX_SLOTS + 1] = {};
    uint32_t position_base[MAX_SLOTS + 1] = {};
};

tt_lzx::tt_lzx() : s(nullptr) {}
tt_lzx::~tt_lzx() { delete s; }

bool tt_lzx::init(int window_bits)
{
    if (window_bits < 15 || window_bits > 21) return false;
    delete s;
    s = new (std::nothrow) state();
    if (!s) return false;
    s->wsize = 1u << window_bits;
    s->win.assign(s->wsize, 0);
    int slots = window_bits == 21 ? 50 : window_bits == 20 ? 42 : window_bits * 2;
    s->main_n = NUM_CHARS + slots * 8;
    for (int i = 0, j = 0; i <= MAX_SLOTS; i += 2) {
        s->extra_bits[i] = (uint8_t)j;
        if (i + 1 <= MAX_SLOTS) s->extra_bits[i + 1] = (uint8_t)j;
        if (i != 0 && j < 17) j++;
    }
    for (int i = 0, j = 0; i <= MAX_SLOTS; i++) { s->position_base[i] = (uint32_t)j; j += 1 << s->extra_bits[i]; }
    return true;
}

/* code lengths [first, last) of a tree, coded through a pre-tree as differences to the lengths the
 * tree had before */
static bool read_lengths(Bits &b, uint8_t *lens, int first, int last)
{
    uint8_t pl[PRETREE_SYMS];
    for (int i = 0; i < PRETREE_SYMS; i++) pl[i] = (uint8_t)b.get(4);
    Tree pre;
    if (!pre.build(pl, PRETREE_SYMS) || pre.empty) return false;
    auto sym = [&]() { uint32_t v = pre.table[b.peek(pre.bits)]; b.drop(pl[v]); return (int)v; };
    for (int x = first; x < last;) {
        int z = sym();
        if (z == 17 || z == 18) {
            int run = z == 17 ? 4 + (int)b.get(4) : 20 + (int)b.get(5);
            if (run > last - x) return false;
            while (run--) lens[x++] = 0;
        } else if (z == 19) {
            int run = 4 + (int)b.get(1);
            z = sym();
            if (z > 16 || run > last - x) return false;
            int v = lens[x] - z; if (v < 0) v += 17;
            while (run--) lens[x++] = (uint8_t)v;
        } else {
            int v = lens[x] - z; if (v < 0) v += 17;
            lens[x++] = (uint8_t)v;
        }
        if (b.pad > 2) return false;
    }
    return true;
}

/* review 73a F9: a frame that failed leaves the state half-updated (block size and type set, trees
 * half built): every later frame of the folder fails too */
bool tt_lzx::frame(const uint8_t *in, size_t n, uint8_t *out, size_t ulen)
{
    if (!s || s->bad) return false;
    bool ok = frame_impl(in, n, out, ulen);
    if (!ok) s->bad = true;
    return ok;
}
bool tt_lzx::frame_impl(const uint8_t *in, size_t n, uint8_t *out, size_t ulen)
{
    if (!s || !ulen || ulen > FRAME) return false;
    state &st = *s;
    Bits b(in, n);
    uint8_t *win = st.win.data();
    const uint32_t mask = st.wsize - 1, start = st.wpos;
    if (!st.header_read) {
        if (b.get(1)) { uint32_t hi = b.get(16), lo = b.get(16); st.intel_size = hi << 16 | lo; }
        st.header_read = true;
    }
    uint32_t todo = (uint32_t)ulen;
    auto put = [&](uint8_t c) { win[st.wpos] = c; st.wpos = (st.wpos + 1) & mask; };
    /* a match of len bytes at distance off, as far as this frame and this block go; the rest waits */
    auto copy = [&](uint32_t off, uint32_t len) {
        uint32_t now = std::min(len, todo);
        if (now > st.block_left) return false;
        for (uint32_t i = 0; i < now; i++) put(win[(st.wpos - off) & mask]);
        todo -= now; st.block_left -= now;
        st.pend_len = len - now; st.pend_off = off;
        return true;
    };
    if (st.pend_len && !copy(st.pend_off, st.pend_len)) return false;
    while (todo) {
        if (!st.block_left) {
            st.block_type = (int)b.get(3);
            uint32_t hi = b.get(16), lo = b.get(8);
            st.block_size = st.block_left = hi << 8 | lo;
            if (!st.block_left || b.pad) return false;
            switch (st.block_type) {
            case 2:
                for (int i = 0; i < ALIGNED_SYMS; i++) st.aligned_len[i] = (uint8_t)b.get(3);
                if (!st.aligned.build(st.aligned_len, ALIGNED_SYMS)) return false;
                [[fallthrough]];
            case 1:
                if (!read_lengths(b, st.main_len, 0, NUM_CHARS) || !read_lengths(b, st.main_len, NUM_CHARS, st.main_n) ||
                    !st.main.build(st.main_len, st.main_n) || st.main.empty) return false;
                if (!read_lengths(b, st.len_len, 0, LENGTH_SYMS) || !st.length.build(st.len_len, LENGTH_SYMS)) return false;
                break;
            case 3: {
                /* 1 to 16 bits of padding up to the next 16-bit word, then R0-R2 and bytes */
                b.to_bytes(true);
                if (b.end - b.p < 12) return false;
                auto le = [&](int o) { return (uint32_t)b.p[o] | (uint32_t)b.p[o + 1] << 8 | (uint32_t)b.p[o + 2] << 16 | (uint32_t)b.p[o + 3] << 24; };
                st.R0 = le(0); st.R1 = le(4); st.R2 = le(8);
                b.p += 12;
                break;
            }
            default: return false;
            }
        }
        if (st.block_type == 3) {
            uint32_t run = std::min(todo, st.block_left);
            if ((size_t)(b.end - b.p) < run) return false;
            for (uint32_t i = 0; i < run; i++) put(b.p[i]);
            b.p += run; todo -= run; st.block_left -= run;
            if (!st.block_left && (st.block_size & 1)) {
                /* an odd-length uncompressed block has a trailing alignment pad byte within its own frame;
                 * if it ends exactly at the frame boundary, do not consume byte 0 of the next frame */
                if (b.p < b.end) b.p++;
                else if (todo) return false;
            }
            continue;
        }
        while (todo && st.block_left) {
            uint32_t m = st.main.table[b.peek(st.main.bits)];
            b.drop(st.main_len[m]);
            if (b.pad > 2) return false;
            if (m < NUM_CHARS) { put((uint8_t)m); todo--; st.block_left--; continue; }
            m -= NUM_CHARS;
            uint32_t len = m & 7, slot = m >> 3, off;
            if (len == 7) {
                if (st.length.empty) return false;
                uint32_t l = st.length.table[b.peek(st.length.bits)];
                b.drop(st.len_len[l]);
                len += l;
            }
            len += 2;
            if (slot > 2) {
                int extra = st.extra_bits[slot];
                if (st.block_type == 1) off = slot == 3 ? 1 : st.position_base[slot] - 2 + b.get(extra);
                else {
                    off = st.position_base[slot] - 2;
                    if (extra >= 3) {
                        if (st.aligned.empty) return false;
                        off += b.get(extra - 3) << 3;
                        uint32_t a = st.aligned.table[b.peek(st.aligned.bits)];
                        b.drop(st.aligned_len[a]);
                        off += a;
                    } else if (extra > 0) off += b.get(extra);
                    else off = 1;
                }
                st.R2 = st.R1; st.R1 = st.R0; st.R0 = off;
            } else if (slot == 0) off = st.R0;
            else if (slot == 1) { off = st.R1; st.R1 = st.R0; st.R0 = off; }
            else { off = st.R2; st.R2 = st.R0; st.R0 = off; }
            if (!off || off > st.wsize || b.pad > 2) return false;
            if (!copy(off, len)) return false;
        }
    }
    for (uint32_t i = 0; i < ulen; i++) out[i] = win[(start + i) & mask];
    /* E8 translation: the compressor replaced the relative target of each CALL by its absolute
     * position in the file (better matches); undo it. Not in the last 10 bytes of a frame, and only
     * in the first 32768 frames. */
    if (st.intel_size && st.frames < 32768 && ulen > 10) {
        int32_t cur = st.intel_pos, size = (int32_t)st.intel_size;
        for (size_t i = 0; i + 10 < ulen;) {
            if (out[i] != 0xE8) { i++; cur++; continue; }
            int32_t abs = (int32_t)((uint32_t)out[i + 1] | (uint32_t)out[i + 2] << 8 | (uint32_t)out[i + 3] << 16 | (uint32_t)out[i + 4] << 24);
            if (abs >= -cur && abs < size) {
                uint32_t rel = abs >= 0 ? (uint32_t)abs - (uint32_t)cur : (uint32_t)abs + (uint32_t)size;
                out[i + 1] = (uint8_t)rel; out[i + 2] = (uint8_t)(rel >> 8); out[i + 3] = (uint8_t)(rel >> 16); out[i + 4] = (uint8_t)(rel >> 24);
            }
            i += 5; cur += 5;
        }
    }
    if (st.frames < 32768) {
        st.intel_pos += (int32_t)ulen;
        st.frames++;
    }
    return true;
}
