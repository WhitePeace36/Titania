/*
 * LZMS, the raw block codec behind the Compression API's COMPRESS_ALGORITHM_LZMS (cabinet.dll
 * Compress/Decompress, src/cabinet.cpp; also the solid-resource codec of WIM/ESD files). Microsoft does
 * not document LZMS ([MS-XCA] covers XPRESS/LZNT1 only); the bitstream follows wimlib's reverse-engineered
 * description, which interoperates with Windows. Independent implementation.
 *
 * A block is read in little-endian 16-bit units from both ends:
 *   forwards   a binary range coder (32-bit range/code, renormalised by 16 bits) whose adaptive
 *              probabilities (zero count of the entry's last 64 bits, clamped to 1..63 of 64) pick the
 *              item type: literal / LZ match / delta match, explicit offset / repeat offset 0-2
 *   backwards  MSB-first bits: five adaptive canonical Huffman codes (literal, LZ offset slot, length
 *              slot, delta offset slot, delta power), rebuilt every 512/1024 symbols from frequencies
 *              halved after each rebuild (classic tree, ties prefer leaves), plus verbatim extra bits
 * Repeat-offset queues are LRU with a one-item delay; delta matches add the difference of two bytes one
 * power-of-two span apart. The whole block passes through an x86 relative-to-absolute address filter.
 */
#include "cab.h"
#include "util/endian.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>

namespace {

constexpr unsigned NUM_LIT = 256, NUM_LEN = 54, NUM_POW = 8, MAX_OFF = 799, MAX_CW = 15;
constexpr uint32_t MAX_BLOCK = 1u << 30;    /* largest buffer the format addresses */

struct SlotTables {
    uint32_t off_base[MAX_OFF + 1] = {};
    uint8_t off_bits[MAX_OFF] = {};
    uint32_t len_base[NUM_LEN + 1] = {};
    uint8_t len_bits[NUM_LEN] = {};
};

/* slot -> (base, extra bits): bases are the running sum of 1 << bits, given as runs of equal extra bits */
constexpr SlotTables make_slot_tables()
{
    constexpr uint8_t off_runs[][2] = { { 0, 8 }, { 2, 9 }, { 3, 7 }, { 4, 10 }, { 5, 15 }, { 6, 15 }, { 7, 20 },
        { 8, 20 }, { 9, 30 }, { 10, 33 }, { 11, 40 }, { 12, 42 }, { 13, 45 }, { 14, 60 }, { 15, 73 }, { 16, 80 },
        { 17, 85 }, { 18, 95 }, { 19, 105 }, { 20, 6 }, { 30, 1 } };
    constexpr uint8_t len_runs[][2] = { { 0, 26 }, { 1, 4 }, { 2, 6 }, { 3, 4 }, { 4, 5 }, { 5, 2 }, { 6, 1 },
        { 7, 1 }, { 8, 1 }, { 9, 1 }, { 10, 1 }, { 16, 1 }, { 30, 1 } };
    SlotTables t;
    uint32_t base = 1;
    unsigned s = 0;
    for (const auto &r : off_runs)
        for (unsigned k = 0; k < r[1]; k++, s++) { t.off_bits[s] = r[0]; t.off_base[s] = base; base += 1u << r[0]; }
    t.off_base[s] = base;
    base = 1;
    s = 0;
    for (const auto &r : len_runs)
        for (unsigned k = 0; k < r[1]; k++, s++) { t.len_bits[s] = r[0]; t.len_base[s] = base; base += 1u << r[0]; }
    t.len_base[s] = base;
    return t;
}
constexpr SlotTables kSlots = make_slot_tables();
static_assert(kSlots.off_base[MAX_OFF - 1] == 0x065be4a5u && kSlots.off_base[MAX_OFF] == 0x465be4a5u, "LZMS offset slots");
static_assert(kSlots.len_base[NUM_LEN - 1] == 0x000108abu && kSlots.len_base[NUM_LEN] == 0x400108abu, "LZMS length slots");

unsigned slot_of(uint32_t v, const uint32_t *base, unsigned n)
{
    return (unsigned)(std::upper_bound(base, base + n, v) - base) - 1;
}

unsigned num_offset_slots(size_t size)
{
    return size < 2 ? 0 : 1 + slot_of((uint32_t)(size - 1), kSlots.off_base, MAX_OFF);
}

inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

/* ---- adaptive binary probabilities ---- */

struct Prob {
    uint32_t zeros = 48;                   /* zero bits among the last 64 */
    uint64_t recent = 0x55555555u;         /* newest bit lowest */
    uint32_t p0() const { return zeros == 0 ? 1 : zeros == 64 ? 63 : zeros; }
    void update(unsigned bit)
    {
        zeros = zeros + (uint32_t)(recent >> 63) - bit;
        recent = (recent << 1) | bit;
    }
};

struct Ctx {
    unsigned state = 0, mask;
    Prob *probs;
};

struct Model {
    Prob main[16], match[32], lz[64], delta[64], lz_rep[2][64], delta_rep[2][64];
    Ctx c_main { 0, 15, main }, c_match { 0, 31, match }, c_lz { 0, 63, lz }, c_delta { 0, 63, delta };
    Ctx c_lz_rep[2] { { 0, 63, lz_rep[0] }, { 0, 63, lz_rep[1] } };
    Ctx c_delta_rep[2] { { 0, 63, delta_rep[0] }, { 0, 63, delta_rep[1] } };
    Model() = default;
    Model(const Model &) = delete;
};

/* ---- adaptive canonical Huffman codes ---- */

struct HuffScratch {
    uint32_t key[MAX_OFF];
    uint32_t w[MAX_OFF];
    uint16_t parent[MAX_OFF];
    uint8_t depth[MAX_OFF];
};

struct Huff {
    unsigned n = 0, rebuild_freq = 0, until = 0;
    HuffScratch *sc = nullptr;
    uint32_t freq[MAX_OFF];
    uint8_t len[MAX_OFF];
    uint16_t code[MAX_OFF];
    uint16_t count[MAX_CW + 1];            /* codewords per length */
    uint16_t sorted[MAX_OFF];              /* symbols by (length, symbol) */

    void init(unsigned nsyms, unsigned freq_period, HuffScratch *scratch)
    {
        n = nsyms;
        rebuild_freq = freq_period;
        sc = scratch;
        for (unsigned s = 0; s < n; s++) freq[s] = 1;
        build();
    }
    /* one more use of sym; on the period boundary rebuild from the counts, then halve them */
    void used(unsigned sym)
    {
        freq[sym]++;
        if (--until == 0) {
            build();
            for (unsigned s = 0; s < n; s++) freq[s] = (freq[s] >> 1) + 1;
        }
    }
    void build();
};

void Huff::build()
{
    until = rebuild_freq;
    memset(count, 0, sizeof(count));
    if (n == 0) return;
    if (n == 1) {
        len[0] = 1;
        code[0] = 0;
        count[1] = 1;
        sorted[0] = 0;
        return;
    }
    /* leaves by (frequency, symbol); every frequency is >= 1, so every symbol takes part */
    /* frequencies stay far below 2^22: at most a rebuild period plus the halved remainder */
    uint32_t *key = sc->key;
    for (unsigned s = 0; s < n; s++) key[s] = (freq[s] << 10) | s;
    std::sort(key, key + n);
    /* two-queue Huffman tree (leaves before internal nodes on equal weight), internal nodes only */
    uint32_t *w = sc->w;
    uint16_t *parent = sc->parent;
    unsigned i = 0, b = 0;
    for (unsigned e = 0; e < n - 1; e++) {
        uint32_t sum = 0;
        for (int k = 0; k < 2; k++) {
            if (i < n && (b == e || (key[i] >> 10) <= w[b])) sum += key[i++] >> 10;
            else { sum += w[b]; parent[b++] = (uint16_t)e; }
        }
        w[e] = sum;
    }
    /* codeword counts per length from internal-node depths (root = n - 2), capped at 15 bits */
    unsigned cnt[MAX_CW + 2] = {};
    uint8_t *depth = sc->depth;
    cnt[1] = 2;
    depth[n - 2] = 0;
    for (int node = (int)n - 3; node >= 0; node--) {
        unsigned d = depth[parent[node]] + 1u;
        depth[node] = (uint8_t)std::min(d, 255u);
        unsigned l = d;
        if (l >= MAX_CW) {
            l = MAX_CW;
            do l--; while (cnt[l] == 0);
        }
        cnt[l]--;
        cnt[l + 1] += 2;
    }
    /* longest codes go to the least frequent symbols */
    unsigned k = 0;
    for (unsigned l = MAX_CW; l >= 1; l--)
        for (unsigned c = 0; c < cnt[l]; c++) len[key[k++] & 0x3FF] = (uint8_t)l;
    uint16_t next[MAX_CW + 1] = {};
    for (unsigned l = 2; l <= MAX_CW; l++) next[l] = (uint16_t)((next[l - 1] + cnt[l - 1]) << 1);
    for (unsigned s = 0; s < n; s++) code[s] = next[len[s]]++;
    for (unsigned l = 1; l <= MAX_CW; l++) count[l] = (uint16_t)cnt[l];
    unsigned at = 0;
    for (unsigned l = 1; l <= MAX_CW; l++)
        for (unsigned s = 0; s < n; s++)
            if (len[s] == l) sorted[at++] = (uint16_t)s;
}

struct Codes {
    HuffScratch scratch;
    Huff lit, lz_off, length, delta_off, power;
    explicit Codes(size_t block)
    {
        unsigned off_syms = num_offset_slots(block);
        lit.init(NUM_LIT, 1024, &scratch);
        lz_off.init(off_syms, 1024, &scratch);
        length.init(NUM_LEN, 512, &scratch);
        delta_off.init(off_syms, 1024, &scratch);
        power.init(NUM_POW, 512, &scratch);
    }
};

/* ---- repeat-offset queues: LRU, the newest entry joins one item late ---- */

/* take repeat entry idx (0..2); 'late' = the previous item put its source in q[0] but it does not count yet */
template <typename T>
T rep_take(T q[4], unsigned idx, unsigned late)
{
    T v = q[idx + late];
    q[idx + late] = q[idx];
    for (unsigned k = idx; k > 0; k--) q[k] = q[k - 1];
    return v;
}

template <typename T>
void rep_push_explicit(T q[4])
{
    q[3] = q[2];
    q[2] = q[1];
    q[1] = q[0];
}

/* ---- x86 address filter (relative <-> absolute call/jump/RIP-relative targets) ---- */

constexpr int32_t X86_ID_WINDOW = 65535, X86_MAX_TRANSLATION = 1023;

/* false only when its 256 KiB table cannot be allocated */
bool x86_filter(uint8_t *data, size_t size, bool undo)
{
    if (size <= 17) return true;
    std::unique_ptr<int32_t[]> last_use(new (std::nothrow) int32_t[65536]);
    if (!last_use) return false;
    for (int i = 0; i < 65536; i++) last_use[i] = -X86_ID_WINDOW - 1;
    int32_t last_x86 = -X86_MAX_TRANSLATION - 1;
    const size_t tail = size - 16;          /* no opcode in the last 16 bytes is translated */
    for (size_t p = 1; p < tail;) {        /* the first byte is never an opcode */
        uint8_t op = data[p];
        unsigned nbytes = 0;
        int32_t max_trans = X86_MAX_TRANSLATION;
        if (op == 0xFF) {
            if (data[p + 1] == 0x15) nbytes = 2;                                 /* call [rip+disp32] */
        } else if (op == 0xF0) {
            if (data[p + 1] == 0x83 && data[p + 2] == 0x05) nbytes = 3;          /* lock add [rip+disp32] */
        } else if (op == 0x48 || op == 0x4C) {                                   /* REX.W lea/mov rip-relative */
            if ((data[p + 2] & 0x07) == 0x05 &&
                (data[p + 1] == 0x8D || (data[p + 1] == 0x8B && !(op & 0x04) && !(data[p + 2] & 0xF0))))
                nbytes = 3;
        } else if (op == 0xE8) {                                                 /* call rel32: needs more evidence */
            nbytes = 1;
            max_trans >>= 1;
        } else if (op == 0xE9) {                                                 /* jmp rel32: skipped, not translated */
            p += 5;
            continue;
        }
        if (!nbytes) { p++; continue; }
        int32_t i = (int32_t)p;
        uint8_t *disp = data + p + nbytes;
        uint16_t target;
        if (undo) {
            if (i - last_x86 <= max_trans) wr32(disp, rd32(disp) - (uint32_t)i);
            target = (uint16_t)(i + rd16(disp));
        } else {
            target = (uint16_t)(i + rd16(disp));
            if (i - last_x86 <= max_trans) wr32(disp, rd32(disp) + (uint32_t)i);
        }
        i += (int32_t)nbytes + 3;
        if (i - last_use[target] <= X86_ID_WINDOW) last_x86 = i;
        last_use[target] = i;
        p += nbytes + 4;
    }
    return true;
}

/* ---- decoder ---- */

struct RangeIn {
    const uint8_t *in;
    size_t n, pos = 4;
    uint32_t range = 0xFFFFFFFFu, code;
    RangeIn(const uint8_t *data, size_t size) : in(data), n(size), code(((uint32_t)rd16(data) << 16) | rd16(data + 2)) {}
    unsigned bit(Ctx &c)
    {
        Prob &pr = c.probs[c.state];
        if (range < 0x10000u) {
            range <<= 16;
            code <<= 16;
            if (pos + 2 <= n) code |= rd16(in + pos);
            pos += 2;                       /* past the end reads zeros; the caller's cursor check rejects it */
        }
        uint32_t bound = (range >> 6) * pr.p0();
        unsigned b = code >= bound;
        if (!b) range = bound;
        else { range -= bound; code -= bound; }
        pr.update(b);
        c.state = ((c.state << 1) | b) & c.mask;
        return b;
    }
};

struct BitsIn {
    const uint8_t *in;
    size_t pos;                             /* bytes before the backwards cursor */
    uint64_t buf = 0, used_bits = 0;
    unsigned avail = 0;
    BitsIn(const uint8_t *data, size_t size) : in(data), pos(size) {}
    uint32_t peek(unsigned nb)
    {
        while (avail < nb) {
            uint16_t u = 0;
            if (pos >= 2) { pos -= 2; u = rd16(in + pos); }
            buf = (buf << 16) | u;
            avail += 16;
        }
        return (uint32_t)((buf >> (avail - nb)) & ((1ull << nb) - 1));
    }
    void skip(unsigned nb) { avail -= nb; used_bits += nb; }
    uint32_t read(unsigned nb)
    {
        if (!nb) return 0;
        uint32_t v = peek(nb);
        skip(nb);
        return v;
    }
    bool sym(Huff &h, unsigned *out)
    {
        uint32_t w = peek(MAX_CW);
        int code = 0, first = 0, index = 0;
        for (unsigned l = 1; l <= MAX_CW; l++) {
            code |= (int)((w >> (MAX_CW - l)) & 1);
            int c = h.count[l];
            if (code - first < c) {
                skip(l);
                *out = h.sorted[index + code - first];
                h.used(*out);
                return true;
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        return false;                       /* no codeword (only a 1-symbol code is incomplete) */
    }
    bool slot_value(Huff &h, const uint32_t *base, const uint8_t *bits, uint32_t *out)
    {
        unsigned s;
        if (!sym(h, &s)) return false;
        *out = base[s] + read(bits[s]);
        return true;
    }
};

struct DecodeState {
    Model m;
    Codes codes;
    explicit DecodeState(size_t n) : codes(n) {}
};

} // namespace

bool tt_lzms_decompress(const uint8_t *in, size_t in_size, uint8_t *o, size_t out_size)
{
    if ((in_size & 1) || in_size < 4 || out_size > MAX_BLOCK) return false;
    std::unique_ptr<DecodeState> st(new (std::nothrow) DecodeState(out_size));
    if (!st) return false;
    Model &m = st->m;
    Codes &cd = st->codes;
    RangeIn rc(in, in_size);
    BitsIn bs(in, in_size);
    uint32_t lz_q[4] = { 1, 2, 3, 4 };
    uint64_t delta_q[4] = { 1, 2, 3, 4 };   /* power << 32 | raw offset */
    unsigned prev = 0;                      /* previous item: 0 literal, 1 LZ, 2 delta */
    size_t pos = 0;
    while (pos < out_size) {
        /* The forwards and backwards streams never overlap in a valid block (2 units of range-coder
         * look-ahead allowed): stops truncated/garbage input early instead of decoding zeros. */
        if (rc.pos + (bs.used_bits + 15) / 16 * 2 > in_size + 4) return false;
        if (!rc.bit(m.c_main)) {
            unsigned lit;
            if (!bs.sym(cd.lit, &lit)) return false;
            o[pos++] = (uint8_t)lit;
            prev = 0;
            continue;
        }
        uint32_t length;
        if (!rc.bit(m.c_match)) {
            uint32_t off;
            if (!rc.bit(m.c_lz)) {
                if (!bs.slot_value(cd.lz_off, kSlots.off_base, kSlots.off_bits, &off)) return false;
                rep_push_explicit(lz_q);
            } else {
                unsigned idx = 0;
                while (idx < 2 && rc.bit(m.c_lz_rep[idx])) idx++;
                off = rep_take(lz_q, idx, prev & 1);
            }
            lz_q[0] = off;
            prev = 1;
            if (!bs.slot_value(cd.length, kSlots.len_base, kSlots.len_bits, &length)) return false;
            if (off > pos || length > out_size - pos) return false;
            const uint8_t *src = o + pos - off;
            for (uint32_t k = 0; k < length; k++) o[pos + k] = src[k];
            pos += length;
            continue;
        }
        uint64_t pair;
        if (!rc.bit(m.c_delta)) {
            unsigned power;
            uint32_t raw;
            if (!bs.sym(cd.power, &power)) return false;
            if (!bs.slot_value(cd.delta_off, kSlots.off_base, kSlots.off_bits, &raw)) return false;
            pair = ((uint64_t)power << 32) | raw;
            rep_push_explicit(delta_q);
        } else {
            unsigned idx = 0;
            while (idx < 2 && rc.bit(m.c_delta_rep[idx])) idx++;
            pair = rep_take(delta_q, idx, prev >> 1);
        }
        delta_q[0] = pair;
        prev = 2;
        if (!bs.slot_value(cd.length, kSlots.len_base, kSlots.len_bits, &length)) return false;
        unsigned power = (unsigned)(pair >> 32);
        uint64_t span = 1ull << power, offset = (uint64_t)(uint32_t)pair << power;
        if (offset + span > pos || length > out_size - pos) return false;
        for (uint32_t k = 0; k < length; k++, pos++)
            o[pos] = (uint8_t)(o[pos - offset] + o[pos - span] - o[pos - offset - span]);
    }
    if (rc.pos + (bs.used_bits + 15) / 16 * 2 > in_size + 4) return false;
    return x86_filter(o, out_size, true);
}

/* ---- encoder ---- */

namespace {

struct RangeOut {
    tt::TryBuf out;
    uint64_t low = 0;
    uint32_t range = 0xFFFFFFFFu, pending = 1;
    uint16_t cache = 0;
    bool first = true;                      /* the first committed unit is a placeholder, never stored */
    bool oom = false;
    void shift_low()
    {
        if ((uint32_t)low < 0xFFFF0000u || (low >> 32) != 0) {
            uint16_t carry = (uint16_t)(low >> 32);
            uint16_t c = cache;
            do {
                if (!first) {
                    uint16_t u = (uint16_t)(c + carry);
                    uint8_t b[2] = { (uint8_t)u, (uint8_t)(u >> 8) };
                    if (!oom && !out.append(b, 2)) oom = true;
                }
                first = false;
                c = 0xFFFF;
            } while (--pending != 0);
            cache = (uint16_t)(low >> 16);
        }
        pending++;
        low = (low & 0xFFFF) << 16;
    }
    void bit(Ctx &c, unsigned b)
    {
        Prob &pr = c.probs[c.state];
        if (range <= 0xFFFFu) { range <<= 16; shift_low(); }
        uint32_t bound = (range >> 6) * pr.p0();
        if (!b) range = bound;
        else { low += bound; range -= bound; }
        pr.update(b);
        c.state = ((c.state << 1) | b) & c.mask;
    }
    void flush() { for (int k = 0; k < 4; k++) shift_low(); }
};

struct BitsOut {
    tt::TryBuf units;                       /* little-endian 16-bit units in write order: the first one ends the block */
    uint64_t buf = 0;
    unsigned count = 0;
    bool oom = false;
    void emit(uint16_t u)
    {
        uint8_t b[2] = { (uint8_t)u, (uint8_t)(u >> 8) };
        if (!oom && !units.append(b, 2)) oom = true;
    }
    void put(uint32_t v, unsigned nb)
    {
        if (!nb) return;
        buf = (buf << nb) | v;
        count += nb;
        while (count >= 16) { count -= 16; emit((uint16_t)(buf >> count)); }
    }
    void sym(Huff &h, unsigned s) { put(h.code[s], h.len[s]); h.used(s); }
    void slot_value(Huff &h, const uint32_t *base, const uint8_t *bits, unsigned nslots, uint32_t v)
    {
        unsigned s = slot_of(v, base, nslots);
        sym(h, s);
        put(v - base[s], bits[s]);
    }
    void flush() { if (count) emit((uint16_t)(buf << (16 - count))); count = 0; }
};

struct EncodeState {
    Model m;
    Codes codes;
    explicit EncodeState(size_t n) : codes(n) {}
};

constexpr unsigned HASH_BITS = 16, WIN_BITS = 20;
constexpr size_t WIN = size_t(1) << WIN_BITS;

inline uint32_t hash3(const uint8_t *p) { return ((uint32_t)(p[0] | (p[1] << 8) | (p[2] << 16)) * 0x9E3779B1u) >> (32 - HASH_BITS); }

inline size_t match_len(const uint8_t *a, const uint8_t *b, size_t max)
{
    size_t l = 0;
    while (l < max && a[l] == b[l]) l++;
    return l;
}

} // namespace

/* shortcut: greedy parse (hash chains over a 1 MiB window, repeat offsets, no delta matches); upgrade to
 * a cost-based near-optimal parse if LZMS ratios matter to a real program. Output is valid LZMS either way. */
bool tt_lzms_compress(const uint8_t *in, size_t n, bool max_effort, tt::TryBuf &out)
{
    out = tt::TryBuf();
    if (n > MAX_BLOCK) return false;
    RangeOut rc;
    BitsOut bs;
    {
        std::unique_ptr<uint8_t[]> buf;
        if (n) {
            buf.reset(new (std::nothrow) uint8_t[n]);
            if (!buf) return false;
            memcpy(buf.get(), in, n);
        }
        if (!x86_filter(buf.get(), n, false)) return false;
        const uint8_t *d = buf.get();
        std::unique_ptr<EncodeState> st(new (std::nothrow) EncodeState(n));
        if (!st) return false;
        Model &m = st->m;
        Codes &cd = st->codes;
        const size_t head_n = size_t(1) << HASH_BITS;
        const size_t chain_n = std::min(n, WIN);
        std::unique_ptr<int32_t[]> head(new (std::nothrow) int32_t[head_n]);
        std::unique_ptr<int32_t[]> chain(chain_n ? new (std::nothrow) int32_t[chain_n] : nullptr);
        if (!head || (chain_n && !chain)) return false;
        std::fill_n(head.get(), head_n, -1);
        if (chain_n) std::fill_n(chain.get(), chain_n, -1);
        const unsigned max_chain = max_effort ? 256 : 32;
        const size_t nice = max_effort ? 258 : 64;
        uint32_t lz_q[4] = { 1, 2, 3, 4 };
        unsigned prev = 0;
        auto insert = [&](size_t p) {
            if (p + 3 > n) return;
            uint32_t h = hash3(d + p);
            chain[p & (WIN - 1)] = head[h];
            head[h] = (int32_t)p;
        };
        for (size_t pos = 0; pos < n;) {
            if (rc.oom || bs.oom) return false;
            size_t avail = n - pos;
            /* repeat offsets first: no offset to send */
            size_t rep_len = 0;
            unsigned rep_idx = 0;
            for (unsigned k = 0; k < 3; k++) {
                uint32_t off = lz_q[k + (prev & 1)];
                if (off > pos) continue;
                size_t l = match_len(d + pos, d + pos - off, avail);
                if (l > rep_len) { rep_len = l; rep_idx = k; }
            }
            size_t best_len = 0, best_off = 0;
            if (avail >= 3) {
                int32_t cand = head[hash3(d + pos)];
                for (unsigned steps = 0; cand >= 0 && steps < max_chain; steps++) {
                    size_t c = (size_t)cand;
                    if (pos - c > WIN - 1) break;
                    size_t l = match_len(d + pos, d + c, avail);
                    if (l > best_len) { best_len = l; best_off = pos - c; if (l >= nice) break; }
                    cand = chain[c & (WIN - 1)];
                }
            }
            size_t take;
            if (rep_len >= 2 && rep_len + 2 >= best_len) {
                rc.bit(m.c_main, 1);
                rc.bit(m.c_match, 0);
                rc.bit(m.c_lz, 1);
                for (unsigned k = 0; k < rep_idx; k++) rc.bit(m.c_lz_rep[k], 1);
                if (rep_idx < 2) rc.bit(m.c_lz_rep[rep_idx], 0);
                lz_q[0] = rep_take(lz_q, rep_idx, prev & 1);
                take = rep_len;
            } else if (best_len >= 3 && (best_len >= 5 || best_off < 65536)) {
                rc.bit(m.c_main, 1);
                rc.bit(m.c_match, 0);
                rc.bit(m.c_lz, 0);
                bs.slot_value(cd.lz_off, kSlots.off_base, kSlots.off_bits, cd.lz_off.n, (uint32_t)best_off);
                rep_push_explicit(lz_q);
                lz_q[0] = (uint32_t)best_off;
                take = best_len;
            } else {
                rc.bit(m.c_main, 0);
                bs.sym(cd.lit, d[pos]);
                prev = 0;
                insert(pos);
                pos++;
                continue;
            }
            prev = 1;
            bs.slot_value(cd.length, kSlots.len_base, kSlots.len_bits, NUM_LEN, (uint32_t)take);
            for (size_t k = 0; k < take; k++) insert(pos + k);
            pos += take;
        }
        rc.flush();
        bs.flush();
    }
    if (rc.oom || bs.oom) return false;
    size_t back = bs.units.size();
    const char *src = bs.units.data();
    uint8_t rev[2048];
    while (back >= 2) {
        size_t chunk = back < sizeof rev ? back : sizeof rev;
        chunk &= ~(size_t)1;
        for (size_t i = 0; i < chunk; i += 2) {
            rev[i]     = (uint8_t)src[back - 2 - i];
            rev[i + 1] = (uint8_t)src[back - 1 - i];
        }
        if (!rc.out.append(rev, chunk)) return false;
        back -= chunk;
    }
    out.swap(rc.out);
    return true;
}
