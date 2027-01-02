/*
 * hid.dll on Linux hidraw.
 *
 *  - Report descriptors (sysfs report_descriptor, readable without access to the device node) are
 *    parsed into preparsed data in the layout Windows' hidparse produces ("HidP KDR" header, 0x68-byte
 *    value caps, link collection nodes): hidapi rebuilds report descriptors from it, so the layout is
 *    part of the ABI. The Windows rules are kept: caps of one main item are stored in reverse order,
 *    every report reserves a byte for its report ID, button caps carry the array's logical range in
 *    the button fields.
 *  - HidP_* work on that data; HidD_* and DeviceIoControl(IOCTL_HID_*) go to hidraw (HIDIOC*).
 *  - Device files: CreateFile("\\?\hid#...") opens the hidraw node (access 0 needs no permission:
 *    attributes, strings and preparsed data come from sysfs). Each handle with read access queues
 *    input reports in its own ring of HidD_SetNumInputBuffers entries (default 32), filled by a
 *    native reader thread, as hidclass does; ReadFile takes the oldest, overlapped reads pend.
 *
 * TITANIA_HID_ROOT=<dir> uses <dir>/sys/class/hidraw and <dir>/dev instead of the system's (tests);
 * a device node there may be a SOCK_SEQPACKET socket, which carries reports both ways.
 */
#include "hid.h"
#include "util/nested_suspend.h"
#include <new>
#include "joystick.h"
#include "com.h"
#include "nt_io.h"
#include "util/code_ptr.h"
#include "util/completing.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/hid_pad_report.h"
#include "util/io_closed.h"
#include "util/io_threads.h"
#include "util/leaf.h"
#include "util/mem_block.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/steam_input_filter.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"

extern bool tt_process_is_shutting_down(void);
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <linux/hidraw.h>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>
#include <algorithm>
#include <unordered_set>

typedef USHORT USAGE;
#define GENERIC_READ  0x80000000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_ALL   0x10000000u

/* ================================================================== preparsed data layout */

namespace {

enum { HIDP_INPUT, HIDP_OUTPUT, HIDP_FEATURE };

constexpr NTSTATUS HIDP_SUCCESS = 0x00110000, HIDP_NULL = (NTSTATUS)0x80110001,
    HIDP_STOP = (NTSTATUS)0x7FFFFFFF,
    HIDP_INVALID_PREPARSED_DATA = (NTSTATUS)0xC0110001, HIDP_INVALID_REPORT_TYPE = (NTSTATUS)0xC0110002,
    HIDP_INVALID_REPORT_LENGTH = (NTSTATUS)0xC0110003, HIDP_USAGE_NOT_FOUND = (NTSTATUS)0xC0110004,
    HIDP_VALUE_OUT_OF_RANGE = (NTSTATUS)0xC0110005, HIDP_BAD_LOG_PHY_VALUES = (NTSTATUS)0xC0110006,
    HIDP_BUFFER_TOO_SMALL = (NTSTATUS)0xC0110007, HIDP_INCOMPATIBLE_REPORT_ID = (NTSTATUS)0xC011000A,
    HIDP_NOT_VALUE_ARRAY = (NTSTATUS)0xC011000B, HIDP_IS_VALUE_ARRAY = (NTSTATUS)0xC011000C,
    HIDP_DATA_INDEX_NOT_FOUND = (NTSTATUS)0xC011000D, HIDP_BUTTON_NOT_PRESSED = (NTSTATUS)0xC011000F,
    HIDP_REPORT_DOES_NOT_EXIST = (NTSTATUS)0xC0110010;

/* one caps entry, as Windows stores it */
struct ValueCaps {
    USHORT usage_page; UCHAR report_id; UCHAR start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG bit_field;
    USHORT end_byte, link_collection;
    USAGE link_usage_page, link_usage;
    ULONG flags;
    ULONG unknown_tokens[8];
    USAGE usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;      /* buttons: the array's logical minimum */
    LONG logical_min, logical_max;   /* buttons: the array's logical maximum in logical_min */
    LONG physical_min, physical_max;
    LONG units, units_exp;
};
static_assert(sizeof(ValueCaps) == 0x68, "Windows value caps layout");
enum { CAPS_HAS_MORE = 0x01, CAPS_CONSTANT = 0x02, CAPS_BUTTON = 0x04, CAPS_ABSOLUTE = 0x08, CAPS_RANGE = 0x10,
       CAPS_STRING_RANGE = 0x40, CAPS_DESIGNATOR_RANGE = 0x80 };
inline bool caps_array(const ValueCaps *c) { return !(c->bit_field & 2); }
inline bool caps_used(const ValueCaps *c) { return c->usage_min || c->usage_max; }

struct CollNode {
    USAGE usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG collection_type;
};
static_assert(sizeof(CollNode) == 16, "Windows link collection layout");

struct Preparsed {
    char magic[8];
    USAGE usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;                /* bytes of caps; the collection nodes follow them */
    USHORT number_link_collection_nodes;
    ValueCaps caps[1];
};
static_assert(offsetof(Preparsed, caps) == 0x2C, "Windows preparsed header layout");
inline CollNode *pp_nodes(Preparsed *p) { return (CollNode *)((char *)p->caps + p->caps_size); }

/* ================================================================== report descriptor parser */

struct Parser {
    int want;                        /* top-level collection to describe (-1: a descriptor without collections) */
    int top = -1, depth = 0, ntop = 0;
    bool numbered = false;
    ValueCaps cur{};                 /* globals + collection link + locals of the next main item */
    std::vector<ValueCaps> gstack, cstack;
    USAGE upage[256], umin[256], umax[256];
    unsigned nus = 0;
    std::vector<ValueCaps> colls;    /* link collections of the wanted top-level collection */
    std::vector<ValueCaps> vals[3];
    uint32_t bits[3][256] = {};
    uint16_t len[3] = {}, data_count[3] = {};
    uint8_t ids[3][32] = {};
    bool bad = false;

    bool wanted() const { return want < 0 ? depth == 0 : depth > 0 && top == want; }
    void reset_locals()
    {
        ValueCaps keep = cur;
        cur = ValueCaps{};
        cur.usage_page = keep.usage_page; cur.logical_min = keep.logical_min; cur.logical_max = keep.logical_max;
        cur.physical_min = keep.physical_min; cur.physical_max = keep.physical_max; cur.units = keep.units;
        cur.units_exp = keep.units_exp; cur.bit_size = keep.bit_size; cur.report_id = keep.report_id;
        cur.report_count = keep.report_count;
        cur.link_collection = keep.link_collection; cur.link_usage_page = keep.link_usage_page; cur.link_usage = keep.link_usage;
        memcpy(cur.unknown_tokens, keep.unknown_tokens, sizeof cur.unknown_tokens);
        nus = 0;
        memset(upage, 0, sizeof upage); memset(umin, 0, sizeof umin); memset(umax, 0, sizeof umax);
    }
    void copy_globals(ValueCaps &d, const ValueCaps &s)
    {
        d.usage_page = s.usage_page; d.logical_min = s.logical_min; d.logical_max = s.logical_max;
        d.physical_min = s.physical_min; d.physical_max = s.physical_max; d.units = s.units; d.units_exp = s.units_exp;
        d.bit_size = s.bit_size; d.report_id = s.report_id; d.report_count = s.report_count;
        memcpy(d.unknown_tokens, s.unknown_tokens, sizeof d.unknown_tokens);
    }
    /* reserved global items (tags 0xC-0xF) are kept as HIDP_UNKNOWN_TOKENs { prefix, -, data }, at
     * most four; a later item with the same tag replaces the earlier one */
    void unknown_global(uint8_t prefix, uint32_t v)
    {
        for (unsigned i = 0; i < 4; i++) {
            ULONG &tok = cur.unknown_tokens[i * 2];
            if (tok && (uint8_t)tok != prefix) continue;
            tok = prefix;
            cur.unknown_tokens[i * 2 + 1] = v;
            return;
        }
    }
    void usage(USAGE page, USAGE u)
    {
        if (!page) page = cur.usage_page;
        if (cur.flags & CAPS_RANGE) nus = 0;
        if (nus >= 256) { bad = true; return; }
        upage[nus] = page; umin[nus] = umax[nus] = u; nus++;
        cur.usage_min = cur.usage_max = u;
        cur.flags &= ~CAPS_RANGE;
    }
    void usage_bound(USAGE page, USAGE u, bool is_max)
    {
        if (!page) page = cur.usage_page;
        if (!(cur.flags & CAPS_RANGE)) { if (is_max) umin[0] = 0; else umax[0] = 0; }
        upage[0] = page;
        if (is_max) { umax[0] = u; cur.usage_max = u; } else { umin[0] = u; cur.usage_min = u; }
        cur.flags |= CAPS_RANGE;
        nus = 1;
    }
    void begin_collection(ULONG type)
    {
        if (depth == 0) { top++; ntop++; }
        if (!tt::try_vec_grow(cstack, cstack.size() + 1)) { bad = true; return; }
        cstack.push_back(cur);
        depth++;
        if (wanted()) {
            ValueCaps c = cur;
            c.usage_page = nus ? upage[0] : cur.usage_page;
            c.usage_min = umin[0];
            c.bit_field = type;
            if (!tt::try_vec_grow(colls, colls.size() + 1)) { bad = true; return; }
            colls.push_back(c);
            cur.link_collection = (USHORT)(colls.size() - 1);
            cur.link_usage_page = c.usage_page;
            cur.link_usage = c.usage_min;
        }
        reset_locals();
    }
    void end_collection()
    {
        if (!depth) { bad = true; return; }
        depth--;
        ValueCaps s = cstack.back(); cstack.pop_back();
        cur.link_collection = s.link_collection; cur.link_usage_page = s.link_usage_page; cur.link_usage = s.link_usage;
        reset_locals();
    }
    void main_item(int type, ULONG bit_field)
    {
        uint32_t &bs = bits[type][cur.report_id];
        if (!bs) bs = 8;
        bs += (uint32_t)cur.bit_size * cur.report_count;
        bool w = wanted();
        if (w) {
            len[type] = std::max<uint16_t>(len[type], (uint16_t)std::min<uint32_t>((bs + 7) / 8, 0xffff));
            ids[type][cur.report_id / 8] |= 1 << (cur.report_id % 8);
        }
        uint32_t start_bit = bs;
        if (!cur.report_count || !w) { reset_locals(); return; }

        unsigned n = std::max(1u, nus);
        bool is_array = !(bit_field & 2);
        if (!is_array) n = std::min<unsigned>(n, cur.report_count);   /* USB HID 1.11 §6.2.2.8: excess usages past REPORT_COUNT are ignored */
        ValueCaps it = cur;
        it.bit_field = bit_field;
        if (!is_array) it.report_count = (USHORT)(it.report_count - (n - 1));
        else start_bit -= (uint32_t)it.report_count * it.bit_size;
        if (!(bit_field & 4)) it.flags |= CAPS_ABSOLUTE;
        if (bit_field & 1) it.flags |= CAPS_CONSTANT;
        if (it.bit_size == 1 || is_array) it.flags |= CAPS_BUTTON;
        it.null_value = is_array ? (USHORT)it.logical_min : (bit_field & 0x40) ? 1 : 0;
        it.data_index_max = (USHORT)(data_count[type] - 1);

        std::vector<ValueCaps> &out = vals[type];
        size_t base = out.size();
        size_t need = 0;
        if (__builtin_add_overflow(base, (size_t)n, &need) || !tt::try_vec_grow(out, need)) { bad = true; reset_locals(); return; }
        out.resize(need);
        for (unsigned i = 0; i < n; i++) {
            if (!is_array) start_bit -= (uint32_t)it.report_count * it.bit_size;
            else if (i) it.flags |= CAPS_HAS_MORE;
            else it.flags &= ~CAPS_HAS_MORE;
            unsigned idx = is_array ? n - i - 1 : i, u = n - 1 - idx;
            it.start_byte = (USHORT)(start_bit / 8);
            it.start_bit = (UCHAR)(start_bit % 8);
            it.total_bits = (USHORT)(it.report_count * it.bit_size);
            it.end_byte = (USHORT)((start_bit + it.total_bits + 7) / 8);
            it.usage_page = upage[u] ? upage[u] : cur.usage_page;
            it.usage_min = umin[u];
            it.usage_max = umax[u];
            int count = (!it.usage_min && !it.usage_max) ? -1 : it.usage_max - it.usage_min;
            it.data_index_min = (USHORT)(it.data_index_max + 1);
            it.data_index_max = (USHORT)(it.data_index_min + count);
            ValueCaps &d = out[base + idx];
            d = it;
            if (d.flags & CAPS_BUTTON) {
                d.logical_min = caps_array(&d) ? d.logical_max : 0;
                d.logical_max = 0; d.physical_min = 0; d.physical_max = 0;
            }
            if (!is_array) it.report_count = 1;
        }
        data_count[type] = (uint16_t)(it.data_index_max + 1);
        reset_locals();
    }

    void parse(const uint8_t *p, size_t len_)
    {
        const uint8_t *end = p + len_;
        while (p < end && !bad) {
            uint8_t b = *p;
            if (b == 0xFE) {   /* long item: skip */
                if (p + 3 > end) break;
                p += 3 + p[1];
                continue;
            }
            unsigned size = b & 3; if (size == 3) size = 4;
            if (p + 1 + size > end) break;
            uint32_t v = 0;
            for (unsigned i = 0; i < size; i++) v |= (uint32_t)p[1 + i] << (8 * i);
            int32_t sv = size == 1 ? (int8_t)v : size == 2 ? (int16_t)v : (int32_t)v;
            unsigned tag = b >> 4, type = (b >> 2) & 3;
            p += 1 + size;
            if (type == 0) {
                switch (tag) {
                case 0x8: main_item(HIDP_INPUT, v); break;
                case 0x9: main_item(HIDP_OUTPUT, v); break;
                case 0xB: main_item(HIDP_FEATURE, v); break;
                case 0xA: begin_collection(v); break;
                case 0xC: end_collection(); break;
                }
            } else if (type == 1) {
                switch (tag) {
                case 0x0: cur.usage_page = (USHORT)v; break;
                case 0x1: cur.logical_min = sv; break;
                case 0x2: cur.logical_max = sv; break;
                case 0x3: cur.physical_min = sv; break;
                case 0x4: cur.physical_max = sv; break;
                case 0x5: cur.units_exp = sv; break;
                case 0x6: cur.units = sv; break;
                case 0x7: cur.bit_size = (USHORT)v; break;
                case 0x8: cur.report_id = (UCHAR)v; if (v) numbered = true; break;
                case 0x9: cur.report_count = (USHORT)v; break;
                case 0xA: if (!tt::try_vec_grow(gstack, gstack.size() + 1)) bad = true; else gstack.push_back(cur); break;
                case 0xB: if (gstack.empty()) bad = true; else { copy_globals(cur, gstack.back()); gstack.pop_back(); } break;
                default: unknown_global((uint8_t)(b & 0xFC), v); break;
                }
            } else if (type == 2) {
                USAGE page = size == 4 ? (USAGE)(v >> 16) : 0;
                switch (tag) {
                case 0x0: usage(page, (USAGE)v); break;
                case 0x1: usage_bound(page, (USAGE)v, false); break;
                case 0x2: usage_bound(page, (USAGE)v, true); break;
                case 0x3: cur.designator_min = cur.designator_max = (USHORT)v; cur.flags &= ~CAPS_DESIGNATOR_RANGE; break;
                case 0x4: cur.designator_min = (USHORT)v; cur.flags |= CAPS_DESIGNATOR_RANGE; break;
                case 0x5: cur.designator_max = (USHORT)v; cur.flags |= CAPS_DESIGNATOR_RANGE; break;
                case 0x7: cur.string_min = cur.string_max = (USHORT)v; cur.flags &= ~CAPS_STRING_RANGE; break;
                case 0x8: cur.string_min = (USHORT)v; cur.flags |= CAPS_STRING_RANGE; break;
                case 0x9: cur.string_max = (USHORT)v; cur.flags |= CAPS_STRING_RANGE; break;
                }
            }
        }
    }

    uint8_t *build(uint32_t *size_out)
    {
        size_t ncaps = vals[0].size() + vals[1].size() + vals[2].size();
        size_t caps_size = ncaps * sizeof(ValueCaps);
        size_t size = offsetof(Preparsed, caps) + caps_size + colls.size() * sizeof(CollNode);
        if (caps_size > 0xffff) return nullptr;
        Preparsed *d = (Preparsed *)calloc(1, size);
        if (!d) return nullptr;   /* the caller skips the collection */
        memcpy(d->magic, "HidP KDR", 8);
        if (!colls.empty()) { d->usage = colls[0].usage_min; d->usage_page = colls[0].usage_page; }
        USHORT at = 0;
        for (int t = 0; t < 3; t++) {
            d->r[t].start = at;
            d->r[t].count = (USHORT)vals[t].size();
            d->r[t].end = (USHORT)(at + vals[t].size());
            d->r[t].byte_length = len[t];
            if (!vals[t].empty()) memcpy(d->caps + at, vals[t].data(), vals[t].size() * sizeof(ValueCaps));
            at = d->r[t].end;
        }
        d->caps_size = (USHORT)caps_size;
        d->number_link_collection_nodes = (USHORT)colls.size();
        CollNode *nodes = pp_nodes(d);
        for (size_t i = 0; i < colls.size(); i++) {
            nodes[i].usage_page = colls[i].usage_page;
            nodes[i].usage = colls[i].usage_min;
            nodes[i].parent = i ? colls[i].link_collection : 0;
            nodes[i].collection_type = colls[i].bit_field;
            if (i) {
                CollNode &par = nodes[nodes[i].parent];
                nodes[i].next_sibling = par.first_child;
                par.first_child = (USHORT)i;
                par.number_of_children++;
            }
        }
        *size_out = (uint32_t)size;
        return (uint8_t *)d;
    }
};

}   /* namespace */

/* number of top-level collections (0 for a descriptor without any) */
static int hid_top_collections(const uint8_t *desc, size_t len, bool *numbered)
{
    Parser *pp_p = new (std::nothrow) Parser();
    if (!pp_p) return 0;
    struct Drop { Parser *p; ~Drop() { delete p; } } drop{pp_p};
    pp_p->want = -2;
    pp_p->parse(desc, len);
    if (numbered) *numbered = pp_p->numbered;
    return pp_p->ntop;
}
/* preparsed data for top-level collection `want` (-1: no collections) */
static bool hid_parse_collection(const uint8_t *desc, size_t len, int want, tt_hid_coll *out)
{
    Parser *pp_p = new (std::nothrow) Parser();
    if (!pp_p) return false;
    struct Drop { Parser *p; ~Drop() { delete p; } } drop{pp_p};
    Parser &p = *pp_p;
    p.want = want;
    p.parse(desc, len);
    if (p.bad) return false;
    out->pp = p.build(&out->pp_len);
    if (!out->pp) return false;
    Preparsed *pp = (Preparsed *)out->pp;
    out->usage = pp->usage; out->usage_page = pp->usage_page;
    for (int t = 0; t < 3; t++) {
        out->len[t] = p.len[t];
        for (unsigned id = 0; id < 256; id++) {
            uint32_t bs = p.bits[t][id];
            out->rlen[t][id] = (bs && (p.ids[t][id / 8] & (1u << (id % 8))))
                ? (uint16_t)std::min<uint32_t>((bs + 7) / 8, 0xffff) : 0;
        }
    }
    memcpy(out->ids, p.ids, sizeof p.ids);
    return true;
}

/* the report: a 0 for the missing report ID, 16 bits per axis (0..65535), the buttons, 4 bits per hat (1..8 clockwise from the
 * top, 0 in the middle). shortcut: a Sony or Nintendo pad whose hidraw node may not be read has this instead of its own reports,
 * until its descriptor is filled from evdev; programs that know those tell them by their length */
bool tt_hid_describe_pad(uint16_t usage, const tt_joy_layout &l, const tt_pad_layout &play, tt_hid_coll *out)
{
    std::vector<uint8_t> d;
    bool ok = true;
    auto put = [&](std::initializer_list<int> v) {
        if (!ok) return;
        size_t need = 0;
        if (__builtin_add_overflow(d.size(), v.size(), &need) || !tt::try_vec_grow(d, need)) { ok = false; return; }
        for (int b : v) d.push_back((uint8_t)b);
    };
    put({ 0x05, 1, 0x09, (uint8_t)usage, 0xA1, 1, 0x15, 0, 0x27, 0xFF, 0xFF, 0, 0 });
    int naxes = 0, nbuttons = play.xbox ? play.nbuttons : l.nbuttons, nhats = 0;
    if (play.xbox) {
        for (int i = 0; i < 5; i++)
            if (play.ax[i] != -1) { put({ 0x05, 1, 0x09, 0x30 + i }); naxes++; }
    } else {
        for (int i = 0; i < l.naxes; i++)        /* the usages of which the kernel makes these axes (hid-input.c) */
            if (l.axes[i] <= ABS_WHEEL) put({ 0x05, 1, 0x09, 0x30 + l.axes[i] });
            else put({ 0x05, 2, 0x09, 0xC4 + l.axes[i] - ABS_GAS });
        naxes = l.naxes;
    }
    if (naxes) put({ 0x75, 16, 0x95, naxes, 0x81, 2 });
    if (nbuttons) put({ 0x05, 9, 0x19, 1, 0x29, nbuttons, 0x25, 1, 0x75, 1, 0x95, nbuttons, 0x81, 2 });
    if (nbuttons % 8) put({ 0x75, 8 - nbuttons % 8, 0x95, 1, 0x81, 1 });
    for (int i = 0; i < l.nhats; i++) {
        if (tt_pad_skip_hat(play, l.hats[i])) continue;
        put({ 0x05, 1, 0x09, 0x39, 0x15, 1, 0x25, 8, 0x35, 0, 0x46, 0x3B, 1, 0x65, 0x14, 0x75, 4, 0x95, 1, 0x81, 0x42 });
        nhats++;
    }
    if (nhats % 2) put({ 0x75, 4, 0x95, 1, 0x81, 1 });
    put({ 0xC0 });
    if (!ok) return false;
    return hid_parse_collection(d.data(), d.size(), 0, out);
}
bool tt_hid_describe_pad(uint16_t usage, const tt_joy_layout &l, tt_hid_coll *out)
{
    tt_pad_layout none;
    return tt_hid_describe_pad(usage, l, none, out);
}

/* ================================================================== HidP_* */

namespace {

#pragma pack(push, 4)
struct HIDP_CAPS {
    USAGE Usage, UsagePage;
    USHORT InputReportByteLength, OutputReportByteLength, FeatureReportByteLength, Reserved[17];
    USHORT NumberLinkCollectionNodes;
    USHORT NumberInputButtonCaps, NumberInputValueCaps, NumberInputDataIndices;
    USHORT NumberOutputButtonCaps, NumberOutputValueCaps, NumberOutputDataIndices;
    USHORT NumberFeatureButtonCaps, NumberFeatureValueCaps, NumberFeatureDataIndices;
};
struct CapsRange {
    USAGE UsageMin, UsageMax;
    USHORT StringMin, StringMax, DesignatorMin, DesignatorMax, DataIndexMin, DataIndexMax;
};
struct HIDP_BUTTON_CAPS {
    USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute;
    USHORT ReportCount, Reserved2;   /* since version 2 of the API */
    ULONG Reserved[9];
    CapsRange Range;   /* NotRange shares it: Usage, -, StringIndex, -, DesignatorIndex, -, DataIndex, - */
};
struct HIDP_VALUE_CAPS {
    USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute, HasNull;
    UCHAR Reserved;
    USHORT BitSize, ReportCount, Reserved2[5];
    ULONG UnitsExp, Units;
    LONG LogicalMin, LogicalMax, PhysicalMin, PhysicalMax;
    CapsRange Range;
};
struct HIDP_LINK_COLLECTION_NODE {
    USAGE LinkUsage, LinkUsagePage;
    USHORT Parent, NumberOfChildren, NextSibling, FirstChild;
    ULONG CollectionType : 8, IsAlias : 1, Reserved : 23;
    void *UserContext;
};
struct HIDP_DATA { USHORT DataIndex, Reserved; ULONG RawValue; };
struct USAGE_AND_PAGE { USAGE Usage, UsagePage; };
#pragma pack(pop)
static_assert(sizeof(HIDP_CAPS) == 64 && sizeof(HIDP_BUTTON_CAPS) == 72 && sizeof(HIDP_VALUE_CAPS) == 72, "hidpi.h layouts");
static_assert(offsetof(HIDP_BUTTON_CAPS, ReportCount) == 16 && offsetof(HIDP_BUTTON_CAPS, Range) == 56 && offsetof(HIDP_VALUE_CAPS, ReportCount) == 20, "hidpi.h layouts");

constexpr uint32_t USAGE_ANY = 0x10000;

struct Filter {
    bool buttons = false, values = false, array = false;
    uint32_t usage_page = USAGE_ANY, usage = USAGE_ANY;
    USHORT collection = 0;
    UCHAR report_id = 0;
    bool check_report_id = false;
};

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

static inline __attribute__((always_inline)) bool hid_readable(const void *p, size_t n)
{
    if (__builtin_expect(!n, 0)) return true;
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    for (;;) {
        uint8_t b;
        if (__builtin_expect(!tt_peek_u8((const void *)a, &b), 0)) return false;
        if (__builtin_expect((a | 4095u) >= last, 1)) return true;
        a = (a | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool hid_writable(void *p, size_t n)
{
    if (__builtin_expect(!n, 0)) return true;
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    for (;;) {
        if (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) return false;
        if (__builtin_expect((a | 4095u) >= last, 1)) return true;
        a = (a | 4095u) + 1;
    }
}
static WINAPI __attribute__((noinline, cold)) void hid_zero_long_ms(void *p, size_t n)
{
    memset(p, 0, n);
}
static inline __attribute__((always_inline)) void hid_zero(void *p, size_t n)
{
    if (__builtin_expect(n <= TT_BLOCK_MAX, 1)) tt_block_fill(p, 0, n);
    else hid_zero_long_ms(p, n);
}

WINAPI TT_NOSP bool pp_valid(const void *p)
{
    TT_LEAF();
    if (!tt_probe_read(p, offsetof(Preparsed, caps))) return false;
    const Preparsed *pp = (const Preparsed *)p;
    if (memcmp(pp->magic, "HidP KDR", 8) != 0) return false;
    uint32_t e0 = (uint32_t)pp->r[0].start + pp->r[0].count;
    uint32_t e1 = (uint32_t)pp->r[1].start + pp->r[1].count;
    uint32_t e2 = (uint32_t)pp->r[2].start + pp->r[2].count;
    uint32_t max_caps = e0 > e1 ? e0 : e1;
    if (e2 > max_caps) max_caps = e2;
    size_t caps_bytes = (size_t)max_caps * sizeof(ValueCaps);
    size_t nodes_end = (size_t)pp->caps_size + (size_t)pp->number_link_collection_nodes * sizeof(CollNode);
    size_t total = offsetof(Preparsed, caps) + (caps_bytes > nodes_end ? caps_bytes : nodes_end);
    return tt_probe_read(p, total);
}

inline const ValueCaps *caps_end(const void *pd, int type)
{
    const Preparsed *p = (const Preparsed *)pd;
    return p->caps + p->r[type].start + p->r[type].count;
}

WINAPI TT_NOSP NTSTATUS caps_range(void *pd, int type, ULONG report_len, ValueCaps **b, ValueCaps **e)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    Preparsed *p = (Preparsed *)pd;
    if (report_len && report_len != p->r[type].byte_length) return HIDP_INVALID_REPORT_LENGTH;
    *b = p->caps + p->r[type].start;
    *e = *b + p->r[type].count;
    return HIDP_SUCCESS;
}
inline __attribute__((always_inline)) bool caps_match(const ValueCaps *c, const Filter &f)
{
    if (!caps_used(c)) return false;
    if (f.buttons && !(c->flags & CAPS_BUTTON)) return false;
    if (f.values && (c->flags & CAPS_BUTTON)) return false;
    if (f.usage_page != USAGE_ANY && (f.usage_page & 0xffff) != c->usage_page) return false;
    if (f.collection && f.collection != c->link_collection) return false;
    if (f.usage == USAGE_ANY) return true;
    return c->usage_min <= (f.usage & 0xffff) && c->usage_max >= (f.usage & 0xffff);
}
/* calls fn(caps) for each match, at most *count times; fn returns HIDP_STOP to stop with success */
template <typename F>
inline __attribute__((always_inline)) NTSTATUS enum_caps(void *pd, int type, ULONG report_len, const Filter &f, USHORT *count, F fn)
{
    ValueCaps *c, *e;
    NTSTATUS st = caps_range(pd, type, report_len, &c, &e);
    if (st != HIDP_SUCCESS) return st;
    long remaining = *count;
    bool incompatible = false;
    for (; st == HIDP_SUCCESS && c != e; c++) {
        if (!caps_match(c, f)) continue;
        if (f.check_report_id && c->report_id != f.report_id) incompatible = true;
        else if (f.array && ((c->flags & CAPS_RANGE) || c->report_count <= 1)) return HIDP_NOT_VALUE_ARRAY;
        else if (remaining-- > 0) st = fn(c);
    }
    if (st == HIDP_STOP) st = HIDP_SUCCESS;
    if (st != HIDP_SUCCESS) return st;
    *count = (USHORT)(*count - remaining);
    if (*count == 0) return incompatible ? HIDP_INCOMPATIBLE_REPORT_ID : HIDP_USAGE_NOT_FOUND;
    if (remaining < 0) return HIDP_BUFFER_TOO_SMALL;
    return HIDP_SUCCESS;
}

WINAPI TT_NOSP __attribute__((noinline)) uint32_t get_bits(const uint8_t *b, ULONG blen, uint32_t bit, uint32_t n)   /* (one spill-free copy: audit_guardrails hot symbol) */
{
    uint32_t v = 0;
    uint64_t max_bit = (uint64_t)blen * 8;
    for (uint32_t i = 0; i < n && i < 32; i++) {
        uint64_t pos = (uint64_t)bit + i;
        if (pos >= max_bit) break;
        v |= (uint32_t)((b[pos / 8] >> (pos % 8)) & 1) << i;
    }
    return v;
}
WINAPI TT_NOSP __attribute__((noinline)) void put_bits(uint8_t *b, ULONG blen, uint32_t bit, uint32_t n, uint32_t v)
{
    uint64_t max_bit = (uint64_t)blen * 8;
    for (uint32_t i = 0; i < n && i < 32; i++) {
        uint64_t pos = (uint64_t)bit + i;
        if (pos >= max_bit) break;
        uint8_t m = (uint8_t)(1 << (pos % 8));
        if ((v >> i) & 1) b[pos / 8] |= m; else b[pos / 8] &= (uint8_t)~m;
    }
}
WINAPI TT_NOSP __attribute__((noinline)) void copy_bits(uint8_t *dst, ULONG dlen, uint32_t dbit, const uint8_t *src, ULONG slen, uint32_t sbit, uint32_t n)
{
    uint64_t max_d = (uint64_t)dlen * 8, max_s = (uint64_t)slen * 8;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t dp = (uint64_t)dbit + i, sp = (uint64_t)sbit + i;
        if (dp >= max_d || sp >= max_s) break;
        uint8_t m = (uint8_t)(1 << (dp % 8));
        if ((src[sp / 8] >> (sp % 8)) & 1) dst[dp / 8] |= m; else dst[dp / 8] &= (uint8_t)~m;
    }
}

/* array caps: the window of field values that select this entry's usages. Entries of one array are
 * stored last-declared first; the ones declared earlier follow, up to the entry without HAS_MORE. */
WINAPI TT_NOSP void array_window(const ValueCaps *c, const ValueCaps *end, LONG *first, LONG *last)
{
    LONG off = 0;
    for (const ValueCaps *e = c; (e->flags & CAPS_HAS_MORE) && e + 1 < end; ) { e++; off += e->usage_max - e->usage_min + 1; }
    LONG lmin = (int16_t)c->null_value;
    *first = lmin + off;
    *last = *first + (c->usage_max - c->usage_min);
}
inline __attribute__((always_inline)) LONG sign_extend(uint32_t v, const ValueCaps *c)
{
    if (c->bit_size >= 32 || c->bit_size <= 1 || c->logical_min >= 0) return (LONG)v;
    uint32_t sign = 1u << (c->bit_size - 1);
    return (LONG)(v & sign ? v | ~((sign << 1) - 1) : v);
}

/* each usage set in the report for a button caps entry */
template <typename F> inline __attribute__((always_inline)) void each_pressed(const ValueCaps *c, const ValueCaps *end, const uint8_t *report, ULONG rlen, F fn)
{
    uint32_t bit0 = c->start_byte * 8u + c->start_bit;
    if (caps_array(c)) {
        LONG first, last;
        array_window(c, end, &first, &last);
        for (uint32_t i = 0; i < c->report_count; i++) {
            LONG v = (LONG)get_bits(report, rlen, bit0 + i * c->bit_size, c->bit_size);
            if (v < first || v > last) continue;
            USAGE u = (USAGE)(c->usage_min + (v - first));
            if (!u && !c->usage_min) continue;   /* usage 0 is "no event" */
            fn((USAGE)u, (USHORT)(c->data_index_min + (v - first)));
        }
        return;
    }
    for (uint32_t u = c->usage_min; u <= c->usage_max; u++) {
        uint32_t i = u - c->usage_min;
        if (i >= c->report_count) break;
        if (get_bits(report, rlen, bit0 + i * c->bit_size, 1)) fn((USAGE)u, (USHORT)(c->data_index_min + i));
    }
}

}   /* namespace */

static WINAPI TT_NOSP NTSTATUS tt_HidP_GetCaps(void *pd, HIDP_CAPS *caps)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (!caps || !hid_writable(caps, sizeof *caps)) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    Preparsed *p = (Preparsed *)pd;
    tt_block_fill(caps, 0, sizeof *caps);
    caps->Usage = p->usage; caps->UsagePage = p->usage_page;
    caps->InputReportByteLength = p->r[0].byte_length;
    caps->OutputReportByteLength = p->r[1].byte_length;
    caps->FeatureReportByteLength = p->r[2].byte_length;
    caps->NumberLinkCollectionNodes = p->number_link_collection_nodes;
    USHORT *n[3][3] = { { &caps->NumberInputButtonCaps, &caps->NumberInputValueCaps, &caps->NumberInputDataIndices },
                        { &caps->NumberOutputButtonCaps, &caps->NumberOutputValueCaps, &caps->NumberOutputDataIndices },
                        { &caps->NumberFeatureButtonCaps, &caps->NumberFeatureValueCaps, &caps->NumberFeatureDataIndices } };
    for (int t = 0; t < 3; t++)
        for (ValueCaps *c = p->caps + p->r[t].start, *e = c + p->r[t].count; c != e; c++) {
            if (!caps_used(c)) continue;
            (*n[t][(c->flags & CAPS_BUTTON) ? 0 : 1])++;
            *n[t][2] = (USHORT)(*n[t][2] + ((c->flags & CAPS_RANGE) ? c->data_index_max - c->data_index_min + 1 : 1));
        }
    return HIDP_SUCCESS;
}

static WINAPI TT_NOSP void fill_range(CapsRange *r, const ValueCaps *c)
{
    tt_block_fill(r, 0, sizeof *r);
    if (c->flags & CAPS_RANGE) { r->UsageMin = c->usage_min; r->UsageMax = c->usage_max; r->DataIndexMin = c->data_index_min; r->DataIndexMax = c->data_index_max; }
    else { r->UsageMin = c->usage_min; r->DataIndexMin = c->data_index_min; }
    if (c->flags & CAPS_STRING_RANGE) { r->StringMin = c->string_min; r->StringMax = c->string_max; }
    else r->StringMin = c->string_min;
    if (c->flags & CAPS_DESIGNATOR_RANGE) { r->DesignatorMin = c->designator_min; r->DesignatorMax = c->designator_max; }
    else r->DesignatorMin = c->designator_min;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetSpecificButtonCaps(int type, USAGE page, USHORT coll, USAGE usage, HIDP_BUTTON_CAPS *caps, USHORT *count, void *pd)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (!count || !hid_writable(count, sizeof *count)) return (NTSTATUS)0xC000000D;
    USHORT cap = *count;
    if (cap && (!caps || !hid_writable(caps, (size_t)cap * sizeof *caps))) return (NTSTATUS)0xC000000D;
    Filter f; f.buttons = true; f.usage_page = page ? page : USAGE_ANY; f.collection = coll; f.usage = usage ? usage : USAGE_ANY;
    NTSTATUS st = enum_caps(pd, type, 0, f, &cap, [&](const ValueCaps *c) {
        HIDP_BUTTON_CAPS *d = caps++;
        tt_block_fill(d, 0, sizeof *d);
        d->UsagePage = c->usage_page; d->ReportID = c->report_id; d->BitField = (USHORT)c->bit_field;
        d->LinkCollection = c->link_collection; d->LinkUsage = c->link_usage; d->LinkUsagePage = c->link_usage_page;
        d->IsRange = (c->flags & CAPS_RANGE) != 0; d->IsStringRange = (c->flags & CAPS_STRING_RANGE) != 0;
        d->IsDesignatorRange = (c->flags & CAPS_DESIGNATOR_RANGE) != 0; d->IsAbsolute = (c->flags & CAPS_ABSOLUTE) != 0;
        d->ReportCount = (c->flags & CAPS_RANGE) ? 1 : c->report_count;   /* (a range: as HIDP_VALUE_CAPS, not seen on Windows) */
        fill_range(&d->Range, c);
        return HIDP_SUCCESS;
    });
    *count = cap;
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetButtonCaps(int type, HIDP_BUTTON_CAPS *caps, USHORT *count, void *pd)
{ return tt_HidP_GetSpecificButtonCaps(type, 0, 0, 0, caps, count, pd); }
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetSpecificValueCaps(int type, USAGE page, USHORT coll, USAGE usage, HIDP_VALUE_CAPS *caps, USHORT *count, void *pd)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (!count || !hid_writable(count, sizeof *count)) return (NTSTATUS)0xC000000D;
    USHORT cap = *count;
    if (cap && (!caps || !hid_writable(caps, (size_t)cap * sizeof *caps))) return (NTSTATUS)0xC000000D;
    Filter f; f.values = true; f.usage_page = page ? page : USAGE_ANY; f.collection = coll; f.usage = usage ? usage : USAGE_ANY;
    NTSTATUS st = enum_caps(pd, type, 0, f, &cap, [&](const ValueCaps *c) {
        HIDP_VALUE_CAPS *d = caps++;
        tt_block_fill(d, 0, sizeof *d);
        d->UsagePage = c->usage_page; d->ReportID = c->report_id; d->BitField = (USHORT)c->bit_field;
        d->LinkCollection = c->link_collection; d->LinkUsage = c->link_usage; d->LinkUsagePage = c->link_usage_page;
        d->IsRange = (c->flags & CAPS_RANGE) != 0; d->IsStringRange = (c->flags & CAPS_STRING_RANGE) != 0;
        d->IsDesignatorRange = (c->flags & CAPS_DESIGNATOR_RANGE) != 0; d->IsAbsolute = (c->flags & CAPS_ABSOLUTE) != 0;
        d->HasNull = (c->bit_field & 0x40) != 0;
        d->BitSize = c->bit_size;
        d->ReportCount = (c->flags & CAPS_RANGE) ? 1 : c->report_count;
        d->UnitsExp = (ULONG)c->units_exp; d->Units = (ULONG)c->units;
        d->LogicalMin = c->logical_min; d->LogicalMax = c->logical_max;
        d->PhysicalMin = c->physical_min; d->PhysicalMax = c->physical_max;
        fill_range(&d->Range, c);
        return HIDP_SUCCESS;
    });
    *count = cap;
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetValueCaps(int type, HIDP_VALUE_CAPS *caps, USHORT *count, void *pd)
{ return tt_HidP_GetSpecificValueCaps(type, 0, 0, 0, caps, count, pd); }

static WINAPI TT_NOSP NTSTATUS tt_HidP_GetLinkCollectionNodes(HIDP_LINK_COLLECTION_NODE *nodes, ULONG *len, void *pd)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (!len || !hid_writable(len, sizeof *len)) return (NTSTATUS)0xC000000D;
    ULONG cap = *len;
    Preparsed *p = (Preparsed *)pd;
    ULONG n = p->number_link_collection_nodes;
    if (cap && (!nodes || (uint64_t)cap * sizeof *nodes > SIZE_MAX || !hid_writable(nodes, (size_t)cap * sizeof *nodes)))
        return (NTSTATUS)0xC000000D;
    *len = n;
    if (cap < n) return HIDP_BUFFER_TOO_SMALL;
    const char *src = (const char *)p->caps + p->caps_size;
    for (ULONG i = 0; i < n; i++) {
        CollNode cn;
        memcpy(&cn, src + (size_t)i * sizeof(CollNode), sizeof cn);
        tt_block_fill(&nodes[i], 0, sizeof nodes[i]);
        nodes[i].LinkUsage = cn.usage; nodes[i].LinkUsagePage = cn.usage_page;
        nodes[i].Parent = cn.parent; nodes[i].NumberOfChildren = cn.number_of_children;
        nodes[i].NextSibling = cn.next_sibling; nodes[i].FirstChild = cn.first_child;
        nodes[i].CollectionType = cn.collection_type & 0xff;
    }
    return HIDP_SUCCESS;
}

/* value of `usage` in a value caps entry (raw bits) */
static inline __attribute__((always_inline)) NTSTATUS read_value(const ValueCaps *c, USAGE usage, const uint8_t *report, ULONG rlen, uint32_t *out)
{
    uint32_t i = (c->flags & CAPS_RANGE) ? (uint32_t)(usage - c->usage_min) : 0;
    if (c->bit_size > 32) return HIDP_BUFFER_TOO_SMALL;
    *out = get_bits(report, rlen, c->start_byte * 8u + c->start_bit + i * c->bit_size, c->bit_size);
    return HIDP_STOP;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetUsageValue(int type, USAGE page, USHORT coll, USAGE usage, ULONG *value, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!value || !hid_writable(value, sizeof *value)) return (NTSTATUS)0xC000000D;
    Filter f; f.values = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) { uint32_t v = 0; NTSTATUS s = read_value(c, usage, (uint8_t *)report, len, &v); *value = v; return s; });
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetScaledUsageValue(int type, USAGE page, USHORT coll, USAGE usage, LONG *value, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!value || !hid_writable(value, sizeof *value)) return (NTSTATUS)0xC000000D;
    Filter f; f.values = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) {
        uint32_t raw; NTSTATUS s = read_value(c, usage, (uint8_t *)report, len, &raw);
        if (s != HIDP_STOP) return s;
        LONG v = sign_extend(raw, c);
        if (c->logical_min > c->logical_max || c->physical_min > c->physical_max) return HIDP_BAD_LOG_PHY_VALUES;
        if (v < c->logical_min || v > c->logical_max) {
            if (c->bit_field & 0x40) { *value = 0; return HIDP_NULL; }
            return HIDP_VALUE_OUT_OF_RANGE;
        }
        if (!c->physical_min && !c->physical_max) *value = v;
        else if (c->logical_max == c->logical_min) *value = c->physical_min;
        else *value = (LONG)((int64_t)c->physical_min + (int64_t)(((uint64_t)((int64_t)v - c->logical_min) * (uint64_t)((int64_t)c->physical_max - c->physical_min)) / (uint64_t)((int64_t)c->logical_max - c->logical_min)));
        return HIDP_STOP;
    });
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetUsageValueArray(int type, USAGE page, USHORT coll, USAGE usage, char *buf, USHORT buf_len, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (buf_len && (!buf || !hid_writable(buf, buf_len))) return (NTSTATUS)0xC000000D;
    Filter f; f.values = true; f.array = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) {
        uint32_t n = (uint32_t)c->bit_size * c->report_count;
        if ((n + 7) / 8 > buf_len) return HIDP_BUFFER_TOO_SMALL;
        hid_zero(buf, buf_len);
        copy_bits((uint8_t *)buf, buf_len, 0, (uint8_t *)report, len, c->start_byte * 8u + c->start_bit, n);
        return HIDP_STOP;
    });
}
static inline __attribute__((always_inline)) NTSTATUS write_value(const ValueCaps *c, USAGE usage, uint8_t *report, ULONG rlen, uint32_t v)
{
    uint32_t i = (c->flags & CAPS_RANGE) ? (uint32_t)(usage - c->usage_min) : 0;
    put_bits(report, rlen, c->start_byte * 8u + c->start_bit + i * c->bit_size, c->bit_size, v);
    return HIDP_STOP;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_SetUsageValue(int type, USAGE page, USHORT coll, USAGE usage, ULONG value, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    Filter f; f.values = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) { return write_value(c, usage, (uint8_t *)report, len, value); });
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_SetScaledUsageValue(int type, USAGE page, USHORT coll, USAGE usage, LONG value, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    Filter f; f.values = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) {
        if (c->logical_min > c->logical_max || c->physical_min > c->physical_max) return HIDP_BAD_LOG_PHY_VALUES;
        LONG v = value;
        if (c->physical_min || c->physical_max) {
            if (value < c->physical_min || value > c->physical_max) return HIDP_VALUE_OUT_OF_RANGE;
            uint64_t pr = (uint64_t)((int64_t)c->physical_max - c->physical_min);
            v = pr ? (LONG)((int64_t)c->logical_min + (int64_t)(((uint64_t)((int64_t)value - c->physical_min) * (uint64_t)((int64_t)c->logical_max - c->logical_min)) / pr)) : c->logical_min;
        }
        return write_value(c, usage, (uint8_t *)report, len, (uint32_t)v);
    });
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_SetUsageValueArray(int type, USAGE page, USHORT coll, USAGE usage, char *buf, USHORT buf_len, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (buf_len && (!buf || !hid_readable(buf, buf_len))) return (NTSTATUS)0xC000000D;
    Filter f; f.values = true; f.array = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT count = 1;
    return enum_caps(pd, type, len, f, &count, [&](const ValueCaps *c) {
        uint32_t n = (uint32_t)c->bit_size * c->report_count;
        if ((n + 7) / 8 > buf_len) return HIDP_BUFFER_TOO_SMALL;
        copy_bits((uint8_t *)report, len, c->start_byte * 8u + c->start_bit, (uint8_t *)buf, buf_len, 0, n);
        return HIDP_STOP;
    });
}

static WINAPI TT_NOSP NTSTATUS tt_HidP_GetUsages(int type, USAGE page, USHORT coll, USAGE *usages, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG cap = *n, got = 0;
    if (cap && (!usages || (uint64_t)cap * sizeof(USAGE) > SIZE_MAX || !hid_writable(usages, (size_t)cap * sizeof(USAGE))))
        return (NTSTATUS)0xC000000D;
    Filter f; f.buttons = true; f.usage_page = page ? page : USAGE_ANY; f.collection = coll; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT limit = 0xffff;
    NTSTATUS st = enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) {
        each_pressed(c, caps_end(pd, type), (uint8_t *)report, len, [&](USAGE u, USHORT) { if (got < cap) usages[got] = u; got++; });
        return HIDP_SUCCESS;
    });
    *n = got;
    if (st != HIDP_SUCCESS) return st;
    return got > cap ? HIDP_BUFFER_TOO_SMALL : HIDP_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetUsagesEx(int type, USHORT coll, USAGE_AND_PAGE *usages, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG cap = *n, got = 0;
    if (cap && (!usages || (uint64_t)cap * sizeof(USAGE_AND_PAGE) > SIZE_MAX || !hid_writable(usages, (size_t)cap * sizeof(USAGE_AND_PAGE))))
        return (NTSTATUS)0xC000000D;
    Filter f; f.buttons = true; f.collection = coll; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT limit = 0xffff;
    NTSTATUS st = enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) {
        each_pressed(c, caps_end(pd, type), (uint8_t *)report, len, [&](USAGE u, USHORT) { if (got < cap) { usages[got].Usage = u; usages[got].UsagePage = c->usage_page; } got++; });
        return HIDP_SUCCESS;
    });
    *n = got;
    if (st != HIDP_SUCCESS) return st;
    return got > cap ? HIDP_BUFFER_TOO_SMALL : HIDP_SUCCESS;
}
/* set (on) or clear one button usage */
static WINAPI TT_NOSP NTSTATUS set_button(const ValueCaps *c, const ValueCaps *end, USAGE usage, uint8_t *report, ULONG rlen, bool on, bool *found)
{
    uint32_t bit0 = c->start_byte * 8u + c->start_bit;
    if (caps_array(c)) {
        LONG first, last, lmin = (int16_t)c->null_value, lmax = c->logical_min;
        array_window(c, end, &first, &last);
        LONG want = first + (usage - c->usage_min);
        int free_slot = -1;
        for (uint32_t i = 0; i < c->report_count; i++) {
            LONG v = (LONG)get_bits(report, rlen, bit0 + i * c->bit_size, c->bit_size);
            if (v == want) {
                if (!on) { put_bits(report, rlen, bit0 + i * c->bit_size, c->bit_size, 0); *found = true; }
                return HIDP_STOP;
            }
            if (free_slot < 0 && (v == 0 || v < lmin || v > lmax)) free_slot = (int)i;   /* empty slot */
        }
        if (!on) return HIDP_STOP;
        if (free_slot < 0) return HIDP_BUFFER_TOO_SMALL;
        put_bits(report, rlen, bit0 + free_slot * c->bit_size, c->bit_size, (uint32_t)want);
        return HIDP_STOP;
    }
    uint32_t bit = bit0 + (uint32_t)(usage - c->usage_min) * c->bit_size;
    if (!on && get_bits(report, rlen, bit, 1)) *found = true;
    put_bits(report, rlen, bit, 1, on);
    return HIDP_STOP;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_SetUsages(int type, USAGE page, USHORT coll, USAGE *usages, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG count = *n;
    if (count && (!usages || (uint64_t)count * sizeof(USAGE) > SIZE_MAX || !hid_readable(usages, (size_t)count * sizeof(USAGE))))
        return (NTSTATUS)0xC000000D;
    bool found = false;
    for (ULONG i = 0; i < count; i++) {
        Filter f; f.buttons = true; f.usage_page = page; f.collection = coll; f.usage = usages[i]; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
        USHORT limit = 1;
        NTSTATUS st = enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) { return set_button(c, caps_end(pd, type), usages[i], (uint8_t *)report, len, true, &found); });
        if (st != HIDP_SUCCESS) { *n = i; return st; }
    }
    return HIDP_SUCCESS;
}

struct HIDP_BUTTON_ARRAY_DATA_ {
    USHORT ArrayIndex;
    BOOLEAN On;
};

static WINAPI TT_NOSP NTSTATUS tt_HidP_GetButtonArray(int type, USAGE page, USHORT coll, USAGE usage,
                                              HIDP_BUTTON_ARRAY_DATA_ *data, USHORT *data_len,
                                              void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!data_len || !hid_writable(data_len, sizeof(USHORT))) return (NTSTATUS)0xC000000D;
    USHORT cap = *data_len;
    if (cap && (!data || !hid_writable(data, (size_t)cap * sizeof(HIDP_BUTTON_ARRAY_DATA_))))
        return (NTSTATUS)0xC000000D;
    Filter f; f.buttons = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT limit = 1;
    USHORT got = 0;
    NTSTATUS st = enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) {
        if ((c->flags & CAPS_RANGE) || c->report_count <= 1 || caps_array(c))
            return (NTSTATUS)0xC0110021u; /* HIDP_STATUS_NOT_BUTTON_ARRAY */
        uint32_t bit0 = c->start_byte * 8u + c->start_bit;
        for (uint32_t i = 0; i < c->report_count; i++) {
            if (get_bits((const uint8_t *)report, len, bit0 + i * c->bit_size, c->bit_size)) {
                if (got < cap) {
                    data[got].ArrayIndex = (USHORT)i;
                    data[got].On = TRUE;
                }
                got++;
            }
        }
        return HIDP_STOP;
    });
    *data_len = got;
    if (st != HIDP_SUCCESS) return st;
    return got > cap ? HIDP_BUFFER_TOO_SMALL : HIDP_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_HidP_SetButtonArray(int type, USAGE page, USHORT coll, USAGE usage,
                                              HIDP_BUTTON_ARRAY_DATA_ *data, USHORT data_len,
                                              void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (data_len && (!data || !hid_readable(data, (size_t)data_len * sizeof(HIDP_BUTTON_ARRAY_DATA_))))
        return (NTSTATUS)0xC000000D;
    Filter f; f.buttons = true; f.usage_page = page; f.collection = coll; f.usage = usage; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
    USHORT limit = 1;
    return enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) {
        if ((c->flags & CAPS_RANGE) || c->report_count <= 1 || caps_array(c))
            return (NTSTATUS)0xC0110021u; /* HIDP_STATUS_NOT_BUTTON_ARRAY */
        for (USHORT k = 0; k < data_len; k++) {
            if (data[k].ArrayIndex >= c->report_count)
                return (NTSTATUS)0xC011000Eu; /* HIDP_STATUS_DATA_INDEX_OUT_OF_RANGE */
        }
        uint32_t bit0 = c->start_byte * 8u + c->start_bit;
        for (USHORT k = 0; k < data_len; k++) {
            put_bits((uint8_t *)report, len, bit0 + (uint32_t)data[k].ArrayIndex * c->bit_size,
                     c->bit_size, data[k].On ? 1u : 0u);
        }
        return HIDP_STOP;
    });
}

static WINAPI TT_NOSP NTSTATUS tt_HidP_GetVersionInternal(ULONG *version)
{
    if (!version || !hid_writable(version, sizeof(ULONG))) return (NTSTATUS)0xC000000D;
    *version = 2u; /* Windows 11 HIDP API version 2 */
    return HIDP_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_UnsetUsages(int type, USAGE page, USHORT coll, USAGE *usages, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG count = *n;
    if (count && (!usages || (uint64_t)count * sizeof(USAGE) > SIZE_MAX || !hid_readable(usages, (size_t)count * sizeof(USAGE))))
        return (NTSTATUS)0xC000000D;
    bool found = false;
    for (ULONG i = 0; i < count; i++) {
        Filter f; f.buttons = true; f.usage_page = page; f.collection = coll; f.usage = usages[i]; f.report_id = (UCHAR)report[0]; f.check_report_id = true;
        USHORT limit = 1;
        NTSTATUS st = enum_caps(pd, type, len, f, &limit, [&](const ValueCaps *c) { return set_button(c, caps_end(pd, type), usages[i], (uint8_t *)report, len, false, &found); });
        if (st != HIDP_SUCCESS) { *n = i; return st; }
    }
    return found ? HIDP_SUCCESS : HIDP_BUTTON_NOT_PRESSED;
}
static WINAPI TT_NOSP ULONG tt_HidP_MaxUsageListLength(int type, USAGE page, void *pd)
{
    Filter f; f.buttons = true; f.usage_page = page ? page : USAGE_ANY;
    USHORT limit = 0xffff;
    ULONG n = 0;
    enum_caps(pd, type, 0, f, &limit, [&](const ValueCaps *c) { n += c->report_count; return HIDP_SUCCESS; });
    return n;
}
static WINAPI TT_NOSP ULONG tt_HidP_MaxDataListLength(int type, void *pd)
{
    Filter f;
    USHORT limit = 0xffff;
    ULONG n = 0;
    enum_caps(pd, type, 0, f, &limit, [&](const ValueCaps *c) {
        n += ((c->flags & CAPS_RANGE) || (c->flags & CAPS_BUTTON)) ? c->report_count : 1;
        return HIDP_SUCCESS;
    });
    return n;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_InitializeReportForID(int type, UCHAR id, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    ValueCaps *c, *e;
    NTSTATUS st = caps_range(pd, type, len, &c, &e);
    if (st != HIDP_SUCCESS) return st;
    hid_zero(report, len);
    while (c != e && (c->report_id != id || !caps_used(c))) c++;
    if (c == e) return HIDP_REPORT_DOES_NOT_EXIST;
    report[0] = (char)id;
    return HIDP_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetData(int type, HIDP_DATA *data, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_readable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG cap = *n, got = 0;
    if (cap && (!data || (uint64_t)cap * sizeof(HIDP_DATA) > SIZE_MAX || !hid_writable(data, (size_t)cap * sizeof(HIDP_DATA))))
        return (NTSTATUS)0xC000000D;
    ValueCaps *c, *e;
    NTSTATUS st = caps_range(pd, type, len, &c, &e);
    if (st != HIDP_SUCCESS) { *n = 0; return st; }
    UCHAR rid = (UCHAR)report[0];
    for (; c != e; c++) {
        if (!caps_used(c) || !c->bit_size || c->report_id != rid) continue;
        if (c->flags & CAPS_BUTTON) {
            each_pressed(c, e, (uint8_t *)report, len, [&](USAGE, USHORT idx) {
                if (got < cap) { data[got].DataIndex = idx; data[got].Reserved = 0; data[got].RawValue = 1; }
                got++;
            });
        } else if (c->flags & CAPS_RANGE) {
            for (uint32_t i = 0; i < c->report_count && c->data_index_min + i <= c->data_index_max; i++) {
                if (got < cap) { data[got].DataIndex = (USHORT)(c->data_index_min + i); data[got].Reserved = 0;
                    data[got].RawValue = get_bits((uint8_t *)report, len, c->start_byte * 8u + c->start_bit + i * c->bit_size, c->bit_size); }
                got++;
            }
        } else if (c->report_count == 1) {
            if (c->bit_size > 32) { *n = got; return HIDP_BUFFER_TOO_SMALL; }
            if (got < cap) { data[got].DataIndex = c->data_index_min; data[got].Reserved = 0;
                data[got].RawValue = get_bits((uint8_t *)report, len, c->start_byte * 8u + c->start_bit, c->bit_size); }
            got++;
        }
    }
    *n = got;
    return got > cap ? HIDP_BUFFER_TOO_SMALL : HIDP_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_SetData(int type, HIDP_DATA *data, ULONG *n, void *pd, char *report, ULONG len)
{
    if (!pp_valid(pd)) return HIDP_INVALID_PREPARSED_DATA;
    if (type < 0 || type > 2) return HIDP_INVALID_REPORT_TYPE;
    if (!len || !report || !hid_writable(report, len)) return HIDP_INVALID_REPORT_LENGTH;
    if (!n || !hid_writable(n, sizeof *n)) return (NTSTATUS)0xC000000D;
    ULONG count = *n;
    if (count && (!data || (uint64_t)count * sizeof(HIDP_DATA) > SIZE_MAX || !hid_readable(data, (size_t)count * sizeof(HIDP_DATA))))
        return (NTSTATUS)0xC000000D;
    ValueCaps *b, *e;
    NTSTATUS st = caps_range(pd, type, len, &b, &e);
    if (st != HIDP_SUCCESS) { *n = 0; return st; }
    UCHAR rid = (UCHAR)report[0];
    ULONG i;
    for (i = 0; i < count; i++) {
        bool found = false, incompatible = false;
        HIDP_DATA *d = &data[i];
        for (ValueCaps *c = b; c != e; c++) {
            if (!caps_used(c) || !c->bit_size || d->DataIndex < c->data_index_min || d->DataIndex > c->data_index_max) continue;
            if (c->report_id != rid) { incompatible = true; continue; }
            found = true;
            uint32_t k = d->DataIndex - c->data_index_min;
            if (c->flags & CAPS_BUTTON) {
                bool cleared = false;
                NTSTATUS s = set_button(c, e, (USAGE)(c->usage_min + k), (uint8_t *)report, len, d->RawValue & 0xff, &cleared);
                if (s == HIDP_STOP && !(d->RawValue & 0xff) && !cleared) { st = HIDP_BUTTON_NOT_PRESSED; break; }
                if (s != HIDP_STOP) { st = s; break; }
            } else if (!(c->flags & CAPS_RANGE) && c->report_count > 1) {
                st = HIDP_IS_VALUE_ARRAY; break;
            } else {
                put_bits((uint8_t *)report, len, c->start_byte * 8u + c->start_bit + k * c->bit_size, c->bit_size, d->RawValue);
            }
            break;
        }
        if (st != HIDP_SUCCESS) break;
        if (!found) { st = incompatible ? HIDP_INCOMPATIBLE_REPORT_ID : HIDP_REPORT_DOES_NOT_EXIST; break; }
    }
    *n = i;
    if (!*n && st == HIDP_SUCCESS) return HIDP_REPORT_DOES_NOT_EXIST;   /* an empty list too (Windows) */
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_UsageListDifference(USAGE *prev, USAGE *cur, USAGE *brk, USAGE *make, ULONG len)
{
    if (len) {
        if ((uint64_t)len * sizeof(USAGE) > SIZE_MAX ||
            !prev || !cur || !brk || !make ||
            !hid_readable(prev, (size_t)len * sizeof(USAGE)) ||
            !hid_readable(cur, (size_t)len * sizeof(USAGE)) ||
            !hid_writable(brk, (size_t)len * sizeof(USAGE)) ||
            !hid_writable(make, (size_t)len * sizeof(USAGE)))
            return (NTSTATUS)0xC000000D;
    }
    auto has = [len](const USAGE *l, USAGE u) { for (ULONG i = 0; i < len && l[i]; i++) if (l[i] == u) return true; return false; };
    ULONG nb = 0, nm = 0;
    for (ULONG i = 0; i < len && prev[i]; i++) if (!has(cur, prev[i])) brk[nb++] = prev[i];
    for (ULONG i = 0; i < len && cur[i]; i++) if (!has(prev, cur[i])) make[nm++] = cur[i];
    if (nb < len) hid_zero(brk + nb, (size_t)(len - nb) * sizeof(USAGE));
    if (nm < len) hid_zero(make + nm, (size_t)(len - nm) * sizeof(USAGE));
    return HIDP_SUCCESS;
}

#pragma pack(push, 4)   /* hidpi.h: pshpack4.h (the pointer is at offset 4 on x64 too) */
struct HIDP_UNKNOWN_TOKEN { UCHAR Token, Reserved[3]; ULONG BitField; };
struct HIDP_EXTENDED_ATTRIBUTES { UCHAR NumGlobalUnknowns, Reserved[3]; HIDP_UNKNOWN_TOKEN *GlobalUnknowns; ULONG Data[1]; };
#pragma pack(pop)
static_assert(offsetof(HIDP_EXTENDED_ATTRIBUTES, Data) == 4 + sizeof(void *), "hidpi.h layout");

/* the reserved global items (Report Descriptor tags 0xC-0xF) in effect for the main item that holds
 * the data index; the tokens are copied behind the header */
static WINAPI TT_NOSP NTSTATUS tt_HidP_GetExtendedAttributes(int type, USHORT index, void *pd, HIDP_EXTENDED_ATTRIBUTES *a, ULONG *len)
{
    ValueCaps *c, *e;
    NTSTATUS st = caps_range(pd, type, 0, &c, &e);
    if (st != HIDP_SUCCESS) return st;
    for (; c != e; c++)
        if (caps_used(c) && index >= c->data_index_min && index <= c->data_index_max) break;
    if (c == e) return HIDP_DATA_INDEX_NOT_FOUND;
    const ULONG head = offsetof(HIDP_EXTENDED_ATTRIBUTES, Data);
    if (!len || !hid_writable(len, sizeof *len)) return (NTSTATUS)0xC000000D;
    unsigned n = 0;
    while (n < 4 && c->unknown_tokens[n * 2]) n++;
    const ULONG need = head + n * (ULONG)sizeof(HIDP_UNKNOWN_TOKEN);
    ULONG cap = *len;
    if (cap < head || !a || !hid_writable(a, cap)) {
        *len = need;
        return HIDP_BUFFER_TOO_SMALL;
    }
    unsigned fit = std::min<unsigned>(n, (cap - head) / sizeof(HIDP_UNKNOWN_TOKEN));
    tt_block_fill(a, 0, head);
    a->NumGlobalUnknowns = (UCHAR)n;
    HIDP_UNKNOWN_TOKEN *tokens = (HIDP_UNKNOWN_TOKEN *)((char *)a + head);
    memcpy((char *)a + offsetof(HIDP_EXTENDED_ATTRIBUTES, GlobalUnknowns), &tokens, sizeof tokens);   /* unaligned on x64 */
    for (unsigned i = 0; i < fit; i++) {
        HIDP_UNKNOWN_TOKEN t = { (UCHAR)c->unknown_tokens[i * 2], {}, c->unknown_tokens[i * 2 + 1] };
        memcpy(&tokens[i], &t, sizeof t);
    }
    *len = need;
    return fit < n ? HIDP_BUFFER_TOO_SMALL : HIDP_SUCCESS;
}

/* ---- HID keyboard usages to i8042 scan codes (set 1), the way kbdhid feeds kbdclass ---- */

namespace {

constexpr NTSTATUS HIDP_I8042_TRANS_UNKNOWN = (NTSTATUS)0xC0110009;
enum : uint16_t { SC_E0 = 0x100, SC_NAV = 0x200, SC_SLASH = 0x400, SC_MAKE_ONLY = 0x800 };

/* keyboard page 0x00-0xE7: set-1 make code, SC_E0 = 0xE0 prefix; 0 = no translation */
const uint16_t kbd_scan[0xE8] = {
    /* 00 */ 0, 0, 0, 0, 0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26,
    /* 10 */ 0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C, 0x02, 0x03,
    /* 20 */ 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x1C, 0x01, 0x0E, 0x0F, 0x39, 0x0C, 0x0D, 0x1A,
    /* 30 */ 0x1B, 0x2B, 0x2B, 0x27, 0x28, 0x29, 0x33, 0x34, 0x35, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
    /* 40 */ 0x41, 0x42, 0x43, 0x44, 0x57, 0x58, SC_E0 | 0x37, 0x46, 0x45 /* Pause */,
             SC_NAV | 0x52, SC_NAV | 0x47, SC_NAV | 0x49, SC_NAV | 0x53, SC_NAV | 0x4F, SC_NAV | 0x51, SC_NAV | 0x4D,
    /* 50 */ SC_NAV | 0x4B, SC_NAV | 0x50, SC_NAV | 0x48, 0x45, SC_SLASH | 0x35, 0x37, 0x4A, 0x4E,
             SC_E0 | 0x1C, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47,
    /* 60 */ 0x48, 0x49, 0x52, 0x53, 0x56, SC_E0 | 0x5D, SC_E0 | 0x5E, 0x59, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B,
    /* 70 */ 0x6C, 0x6D, 0x6E, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, SC_E0 | 0x20,
    /* 80 */ SC_E0 | 0x30, SC_E0 | 0x2E, 0, 0, 0, 0x7E, 0, 0x73, 0x70, 0x7D, 0x79, 0x7B, 0x5C, 0, 0, 0,
    /* 90 */ SC_MAKE_ONLY | 0xF2, SC_MAKE_ONLY | 0xF1, 0x78, 0x77, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* A0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* B0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* C0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* D0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* E0 */ 0x1D, 0x2A, 0x38, SC_E0 | 0x5B, SC_E0 | 0x1D, 0x36, SC_E0 | 0x38, SC_E0 | 0x5C,
};
/* consumer page usages with a scan code (Microsoft's keyboard scan code specification) */
const struct { USAGE usage; uint8_t scan; } consumer_scan[] = {
    { 0xB5, 0x19 }, { 0xB6, 0x10 }, { 0xB7, 0x24 }, { 0xCD, 0x22 }, { 0xE2, 0x20 }, { 0xE9, 0x30 }, { 0xEA, 0x2E },
    { 0x183, 0x6D }, { 0x18A, 0x6C }, { 0x192, 0x21 }, { 0x194, 0x6B }, { 0x221, 0x65 }, { 0x223, 0x32 },
    { 0x224, 0x6A }, { 0x225, 0x69 }, { 0x226, 0x68 }, { 0x227, 0x67 }, { 0x22A, 0x66 },
};

enum : ULONG { MOD_LCTRL = 0x01, MOD_LSHIFT = 0x02, MOD_LALT = 0x04, MOD_RCTRL = 0x10, MOD_RSHIFT = 0x20,
               MOD_RALT = 0x40, MOD_CAPS = 0x100, MOD_SCROLL = 0x200, MOD_NUM = 0x400 };
typedef BOOLEAN (WINAPI *InsertScanCodes)(void *ctx, char *codes, ULONG len);

/* hidpi.h gives the callback no calling convention: on i386 keep esp across the call so a cdecl
 * callback works as well as a stdcall one. noipa prevents GCC IPA-modref from treating the inline
 * asm as opaque to guest side effects and dead-storing state across callback execution. */
static WINAPI [[gnu::noinline]] bool hid_code_callable(const void *fn)
{
    return tt_code_callable(fn);
}

#ifdef __x86_64__
static WINAPI TT_NOSP [[gnu::noinline]] BOOLEAN insert_codes_app(InsertScanCodes fn, void *ctx, uint8_t *codes, ULONG n)
{
    struct CodesBuf { uint8_t b[16]; };
    tt::GuestScratch<CodesBuf> sc;
    if (!sc) return FALSE;
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    memcpy(sc->b, codes, n <= 16 ? n : 16);
    BOOLEAN res;
    { tt::AppCall app; res = fn(ctx, (char *)sc->b, n); }
    sc_undo.end();
    return res;
}
WINAPI TT_NOSP
#endif
[[gnu::noinline, gnu::noipa]] BOOLEAN insert_codes(InsertScanCodes fn, void *ctx, uint8_t *codes, ULONG n)
{
#if defined(__i386__)
    struct CodesBuf { uint8_t b[16]; };
    tt::GuestScratch<CodesBuf> sc;
    if (!sc) return FALSE;
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    memcpy(sc->b, codes, n <= 16 ? n : 16);
    BOOLEAN res;
    {
        tt::AppCall app;
        struct { InsertScanCodes fn; void *ctx; uint8_t *codes; ULONG n; } a = { fn, ctx, sc->b, n };
        ULONG r;
        __asm__ volatile("movl %%esp, %%esi\n\t"
                         "andl $-16, %%esp\n\tsubl $4, %%esp\n\t"
                         "pushl 12(%1)\n\tpushl 8(%1)\n\tpushl 4(%1)\n\t"
                         "call *(%1)\n\t"
                         "movl %%esi, %%esp"
                         : "=a"(r) : "D"(&a) : "esi", "ecx", "edx", "memory", "cc");
        res = (BOOLEAN)r;
    }
    sc_undo.end();
    return res;
#else
    return insert_codes_app(fn, ctx, codes, n);
#endif
}

/* the scan code sequence of one usage change; updates the modifier state. 0 bytes: nothing to send */
WINAPI TT_NOSP NTSTATUS translate_usage(USAGE page, USAGE u, bool make, ULONG *mods, uint8_t *out, ULONG *n)
{
    *n = 0;
    auto put = [&](uint16_t code, bool brk) __attribute__((always_inline)) {
        if (code & SC_E0) out[(*n)++] = 0xE0;
        out[(*n)++] = (uint8_t)((code & 0xFF) | (brk ? 0x80 : 0));
    };
    if (page == 0x0C) {
        for (auto &m : consumer_scan)
            if (m.usage == u) { put(SC_E0 | m.scan, !make); return HIDP_SUCCESS; }
        return HIDP_I8042_TRANS_UNKNOWN;
    }
    if (page != 0x07 || u >= 0xE8 || !kbd_scan[u]) return HIDP_I8042_TRANS_UNKNOWN;
    uint16_t code = kbd_scan[u];
    ULONG m = *mods;
    bool shift = m & (MOD_LSHIFT | MOD_RSHIFT), ctrl = m & (MOD_LCTRL | MOD_RCTRL), alt = m & (MOD_LALT | MOD_RALT);
    if (u >= 0xE0) {   /* modifiers */
        if (make) *mods |= 1u << (u - 0xE0); else *mods &= ~(1u << (u - 0xE0));
        put(code, !make);
        return HIDP_SUCCESS;
    }
    switch (u) {
    case 0x39: case 0x47: case 0x53:   /* Caps, Scroll and Num Lock toggle on make */
        if (make) *mods ^= u == 0x39 ? MOD_CAPS : u == 0x47 ? MOD_SCROLL : MOD_NUM;
        put(code, !make);
        return HIDP_SUCCESS;
    case 0x46:   /* Print Screen: SysRq with Alt, no fake shift with Ctrl or Shift */
        if (alt) put(0x54, !make);
        else if (ctrl || shift) put(SC_E0 | 0x37, !make);
        else if (make) { put(SC_E0 | 0x2A, false); put(SC_E0 | 0x37, false); }
        else { put(SC_E0 | 0x37, true); put(SC_E0 | 0x2A, true); }
        return HIDP_SUCCESS;
    case 0x48:   /* Pause: E1 1D 45 on Make, E1 9D C5 on Break; Break with Ctrl */
        if (ctrl) {
            if (make) { put(SC_E0 | 0x46, false); put(SC_E0 | 0x46, true); }
        } else {
            static const uint8_t pause_mk[3] = { 0xE1, 0x1D, 0x45 };
            static const uint8_t pause_bk[3] = { 0xE1, 0x9D, 0xC5 };
            memcpy(out, make ? pause_mk : pause_bk, 3);
            *n = 3;
        }
        return HIDP_SUCCESS;
    }
    if (code & SC_MAKE_ONLY) {
        if (make) put(code & 0xFF, false);
        return HIDP_SUCCESS;
    }
    if (code & (SC_NAV | SC_SLASH)) {
        /* the extended navigation keys and keypad '/': an i8042 keyboard wraps them in fake shift
         * presses (released while Shift is down; navigation keys: pressed while Num Lock is on) */
        bool nav = code & SC_NAV;
        code = (uint16_t)(SC_E0 | (code & 0xFF));
        if (shift) {
            if (make) {
                if (m & MOD_LSHIFT) put(SC_E0 | 0x2A, true);
                if (m & MOD_RSHIFT) put(SC_E0 | 0x36, true);
                put(code, false);
            } else {
                put(code, true);
                if (m & MOD_LSHIFT) put(SC_E0 | 0x2A, false);
                if (m & MOD_RSHIFT) put(SC_E0 | 0x36, false);
            }
            return HIDP_SUCCESS;
        }
        if (nav && (m & MOD_NUM)) {
            if (make) { put(SC_E0 | 0x2A, false); put(code, false); }
            else { put(code, true); put(SC_E0 | 0x2A, true); }
            return HIDP_SUCCESS;
        }
    }
    put(code, !make);
    return HIDP_SUCCESS;
}

}   /* namespace */

/* each usage up to the list's end or a zero; KeyAction: HidP_Keyboard_Break 0, HidP_Keyboard_Make 1 */
template <typename Get>
static inline __attribute__((always_inline)) NTSTATUS translate_list(ULONG len, int action, ULONG *mods, InsertScanCodes fn, void *ctx, Get get)
{
    for (ULONG i = 0; i < len; i++) {
        USAGE page, u;
        get(i, &page, &u);
        if (!u) break;
        uint8_t codes[16];
        ULONG n;
        NTSTATUS st = translate_usage(page, u, action == 1, mods, codes, &n);
        if (st != HIDP_SUCCESS) return st;
        if (n && !insert_codes(fn, ctx, codes, n)) break;   /* the callback could not take them: stop */
    }
    return HIDP_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_TranslateUsagesToI8042ScanCodes(USAGE *list, ULONG len, int action, ULONG *mods,
                                                               InsertScanCodes fn, void *ctx)
{
    if (len && (!list || !mods || !hid_code_callable((const void *)fn) || (uint64_t)len * sizeof(USAGE) > SIZE_MAX ||
                !hid_readable(list, (size_t)len * sizeof(USAGE)) || !hid_writable(mods, sizeof *mods)))
        return (NTSTATUS)0xC000000D;
    return translate_list(len, action, mods, fn, ctx, [list](ULONG i, USAGE *page, USAGE *u) { *page = 0x07; *u = list[i]; });
}
static WINAPI TT_NOSP NTSTATUS tt_HidP_TranslateUsageAndPagesToI8042ScanCodes(USAGE_AND_PAGE *list, ULONG len, int action,
                                                                      ULONG *mods, InsertScanCodes fn, void *ctx)
{
    if (len && (!list || !mods || !hid_code_callable((const void *)fn) || (uint64_t)len * sizeof(USAGE_AND_PAGE) > SIZE_MAX ||
                !hid_readable(list, (size_t)len * sizeof(USAGE_AND_PAGE)) || !hid_writable(mods, sizeof *mods)))
        return (NTSTATUS)0xC000000D;
    return translate_list(len, action, mods, fn, ctx, [list](ULONG i, USAGE *page, USAGE *u) { *page = list[i].UsagePage; *u = list[i].Usage; });
}

/* ================================================================== devices (sysfs) */

static pthread_mutex_t devs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_hid_dev *> devs;
static char root_sys[512], root_dev[512];
static pthread_once_t root_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t hid_ino_lock = PTHREAD_MUTEX_INITIALIZER;
static int hid_ino = -1, hid_dev_wd = -1, hid_sys_wd = -1;
static uint64_t hid_dirty_gen = 1, hid_clean_gen = 0;
static tt_si_source hid_last_si;
static bool hid_has_last_si = false;
static uint64_t hid_last_si_gen = 0;

static void hid_try_arm_inotify_locked(void)
{
    if (hid_ino < 0) hid_ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (hid_ino < 0) return;
    constexpr uint32_t m = IN_CREATE | IN_DELETE | IN_ATTRIB | IN_MOVED_TO | IN_MOVED_FROM;
    if (hid_dev_wd < 0) hid_dev_wd = inotify_add_watch(hid_ino, root_dev, m);
    if (hid_sys_wd < 0) hid_sys_wd = inotify_add_watch(hid_ino, root_sys, m);
}
static bool hid_drain_inotify_dirty(void)
{
    tt::SysvScopedLock l(hid_ino_lock);
    bool newly_armed = (hid_dev_wd < 0 || hid_sys_wd < 0);
    if (newly_armed) {
        hid_try_arm_inotify_locked();
        if (hid_dev_wd < 0 || hid_sys_wd < 0) return true;   /* cannot watch both: force full scan */
    }
    alignas(struct inotify_event) char buf[4096];
    bool changed = newly_armed;
    for (;;) {
        ssize_t n;
        do { n = read(hid_ino, buf, sizeof buf); } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        for (ssize_t off = 0; off < n; ) {
            auto *ev = reinterpret_cast<const struct inotify_event *>(buf + off);
            if (ev->mask & (IN_Q_OVERFLOW | IN_IGNORED)) {
                if (ev->mask & IN_IGNORED) {
                    if (ev->wd == hid_dev_wd) hid_dev_wd = -1;
                    if (ev->wd == hid_sys_wd) hid_sys_wd = -1;
                }
                changed = true;
            } else if (ev->wd == hid_sys_wd) {
                changed = true;
            } else if (ev->wd == hid_dev_wd && ev->len && !strncmp(ev->name, "hidraw", 6)) {
                changed = true;
            }
            off += (ssize_t)sizeof(*ev) + ev->len;
        }
    }
    if (changed) __atomic_add_fetch(&hid_dirty_gen, 1, __ATOMIC_ACQ_REL);
    return false;
}
static bool hid_si_read_env(void **env, void **ver)
{
    void *pp = nullptr;
    return tt_peb && tt_probe_peek_copy(&pp, tt_peb + PEB_ProcessParameters, sizeof pp) && pp &&
           tt_probe_peek_copy(env, &((RTL_USER_PROCESS_PARAMETERS *)pp)->Environment, sizeof *env) &&
           tt_probe_peek_copy(ver, &((RTL_USER_PROCESS_PARAMETERS *)pp)->EnvironmentVersion, sizeof *ver);
}
static tt_si_source hid_si_source_now(void)
{
    tt_si_source s;
    if (!hid_si_read_env(&s.env, &s.version)) s.env = nullptr;
    if (tt_si_getenv("SteamVirtualGamepadInfo", s.file)) s.file_id = tt_si_file_id_of(s.file.c_str());
    return s;
}
static bool hid_si_unchanged(void)
{
    tt_si_source snap;
    {
        tt::SysvScopedLock l(hid_ino_lock);
        if (!hid_has_last_si) return false;
        snap = hid_last_si;
    }
    void *e = nullptr, *v = nullptr;
    if (!snap.env || !hid_si_read_env(&e, &v) || e != snap.env || v != snap.version) return false;
    return snap.file.empty() || tt_si_file_id_of(snap.file.c_str()) == snap.file_id;
}
static void root_init(void)
{
    std::string r;
    tt_si_getenv("TITANIA_HID_ROOT", r);
    snprintf(root_sys, sizeof root_sys, "%s/sys/class/hidraw", r.c_str());
    snprintf(root_dev, sizeof root_dev, "%s/dev", r.c_str());
    tt::SysvScopedLock l(hid_ino_lock);
    hid_try_arm_inotify_locked();
}
const char *tt_hid_dev_dir(void) { pthread_once(&root_once, root_init); return root_dev; }

static bool read_text(const char *path, char *out, size_t n)
{
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    ssize_t r;
    do { r = read(fd, out, n - 1); } while (r < 0 && errno == EINTR);
    close(fd);
    if (r < 0) return false;
    out[r] = 0;
    while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == ' ')) out[--r] = 0;
    return true;
}
static long read_hex(const char *path, long def)
{
    char b[64];
    if (!read_text(path, b, sizeof b) || !*b) return def;
    return strtol(b, NULL, 16);
}
static bool exists(const char *p) { return access(p, F_OK) == 0; }
static uint32_t fnv(const char *s) { return tt_fnv1a_32(s, strlen(s)); }

static bool hid_is_game_controller(const tt_hid_dev *d)
{
    if (!d) return false;
    for (int i = 0; i < d->ncoll; i++)
        if (d->coll[i].usage_page == 1 && (d->coll[i].usage == 4 || d->coll[i].usage == 5 || d->coll[i].usage == 8))
            return true;
    return false;
}
static void free_dev(tt_hid_dev *d);

static tt_hid_dev *scan_one(const char *sysname, const tt_si_policy &pol)
{
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", root_dev, sysname);
    if (!exists(path)) return nullptr;
    snprintf(path, sizeof path, "%s/%s/device", root_sys, sysname);
    struct FreeChar { char *p; ~FreeChar() { free(p); } };
    FreeChar rp{realpath(path, nullptr)};
    if (!rp.p) return nullptr;
    const char *dev = rp.p;
    FreeChar uev_buf{(char *)malloc(4096)};
    snprintf(path, sizeof path, "%s/uevent", dev);
    if (!uev_buf.p || !read_text(path, uev_buf.p, 4096)) return nullptr;
    char *uevent = uev_buf.p;
    tt_hid_dev *d = tt::zalloc<tt_hid_dev>();
    if (!d) return nullptr;
    snprintf(d->sysname, sizeof d->sysname, "%s", sysname);
    snprintf(d->node, sizeof d->node, "%s/%s", root_dev, sysname);
    snprintf(d->syspath, sizeof d->syspath, "%s", dev);
    d->iface = -1;
    d->if_class[0] = 3;
    char uniq[128] = "", phys[128] = "";
    char *saveptr = nullptr;
    for (char *line = strtok_r(uevent, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
        unsigned b, v, p;
        if (sscanf(line, "HID_ID=%x:%x:%x", &b, &v, &p) == 3) { d->bus = (uint16_t)b; d->vid = (uint16_t)v; d->pid = (uint16_t)p; }
        else if (!strncmp(line, "HID_NAME=", 9)) snprintf(d->name, sizeof d->name, "%s", line + 9);
        else if (!strncmp(line, "HID_UNIQ=", 9)) snprintf(uniq, sizeof uniq, "%s", line + 9);
        else if (!strncmp(line, "HID_PHYS=", 9)) snprintf(phys, sizeof phys, "%s", line + 9);
    }
    /* the USB interface and device above the HID device */
    size_t up_len = strlen(dev), usb_if_len = 0, usb_dev_len = 0;
    for (int i = 0; i < 4 && up_len > 1; i++) {
        size_t sl = up_len;
        while (sl > 0 && dev[sl - 1] != '/') sl--;
        if (sl == 0) break;
        up_len = sl - 1;
        if (!usb_if_len) {
            snprintf(path, sizeof path, "%.*s/bInterfaceNumber", (int)up_len, dev);
            if (exists(path)) usb_if_len = up_len;
        }
        snprintf(path, sizeof path, "%.*s/idVendor", (int)up_len, dev);
        if (exists(path)) { usb_dev_len = up_len; break; }
    }
    if (usb_if_len) {
        snprintf(path, sizeof path, "%.*s/bInterfaceNumber", (int)usb_if_len, dev);
        d->iface = (int)read_hex(path, -1);
        snprintf(path, sizeof path, "%.*s/bInterfaceClass", (int)usb_if_len, dev);
        d->if_class[0] = (uint8_t)read_hex(path, 3);
        snprintf(path, sizeof path, "%.*s/bInterfaceSubClass", (int)usb_if_len, dev);
        d->if_class[1] = (uint8_t)read_hex(path, 0);
        snprintf(path, sizeof path, "%.*s/bInterfaceProtocol", (int)usb_if_len, dev);
        d->if_class[2] = (uint8_t)read_hex(path, 0);
    }
    if (usb_dev_len) {
        snprintf(path, sizeof path, "%.*s/bNumInterfaces", (int)usb_dev_len, dev);
        d->num_ifaces = (int)read_hex(path, 1);
        snprintf(path, sizeof path, "%.*s/bcdDevice", (int)usb_dev_len, dev);
        d->ver = (uint16_t)read_hex(path, 0);
        snprintf(path, sizeof path, "%.*s/manufacturer", (int)usb_dev_len, dev);
        read_text(path, d->manufacturer, sizeof d->manufacturer);
        snprintf(path, sizeof path, "%.*s/product", (int)usb_dev_len, dev);
        read_text(path, d->product, sizeof d->product);
        snprintf(path, sizeof path, "%.*s/serial", (int)usb_dev_len, dev);
        read_text(path, d->serial, sizeof d->serial);
    } else {
        /* the input device the HID driver made knows the version */
        snprintf(path, sizeof path, "%s/input", dev);
        DIR *in = opendir(path);
        if (in) {
            struct dirent *e;
            while ((e = readdir(in))) if (!strncmp(e->d_name, "input", 5)) {
                snprintf(path, sizeof path, "%s/input/%s/id/version", dev, e->d_name);
                d->ver = (uint16_t)read_hex(path, 0);
                break;
            }
            closedir(in);
        }
        snprintf(d->product, sizeof d->product, "%s", d->name);
        if (d->bus == 5) {   /* Bluetooth: the address, as Windows shows it (hex digits only) */
            size_t k = 0;
            for (const char *s = uniq; *s && k + 1 < sizeof d->serial; s++) if (*s != ':') d->serial[k++] = *s;
        } else snprintf(d->serial, sizeof d->serial, "%s", uniq);
    }
    if (!*d->product) snprintf(d->product, sizeof d->product, "%s", d->name);
    char pos[PATH_MAX];
    if (usb_dev_len) {
        snprintf(pos, sizeof pos, "%.*s", (int)usb_dev_len, dev);
    } else {
        const char *sl = strrchr(dev, '/');
        int plen = sl ? (int)(sl - dev) : 0;
        snprintf(pos, sizeof pos, "%.*s/%s", plen, dev, phys);
    }
    d->usb_hash = fnv(pos);
    snprintf(path, sizeof path, "%s/%d", pos, d->iface);
    d->hash = fnv(path);

    /* the report descriptor */
    std::vector<uint8_t> desc;
    int fd;
    snprintf(path, sizeof path, "%s/report_descriptor", dev);
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        uint8_t buf[1024];
        for (;;) {
            ssize_t r = read(fd, buf, sizeof buf);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            size_t need = 0;
            if (__builtin_add_overflow(desc.size(), (size_t)r, &need) || !tt::try_vec_grow(desc, need)) {
                desc.clear();
                break;
            }
            desc.insert(desc.end(), buf, buf + r);
        }
        close(fd);
    }
    int ntop = hid_top_collections(desc.data(), desc.size(), &d->numbered);
    int n = ntop ? ntop : 1;
    d->coll = tt::zalloc<tt_hid_coll>(n);
    if (!d->coll) { free(d); return nullptr; }
    for (int i = 0; i < n; i++)
        if (hid_parse_collection(desc.data(), desc.size(), ntop ? i : -1, &d->coll[d->ncoll])) d->ncoll++;
    if (!d->ncoll) { free(d->coll); free(d); return nullptr; }
    if (tt_si_device_hidden(pol, TT_SI_HIDRAW, d->vid, d->pid, d->name, hid_is_game_controller(d))) {
        TT_TRACE("hid: hidden by Steam Input filter: %s \"%s\" (%04x:%04x)\n", sysname, d->name, d->vid, d->pid);
        free_dev(d);
        return nullptr;
    }
    d->present = true;
    return d;
}

static bool same_dev(const tt_hid_dev *a, const tt_hid_dev *b)
{
    if (strcmp(a->syspath, b->syspath) || a->ncoll != b->ncoll || a->vid != b->vid || a->pid != b->pid) return false;
    for (int i = 0; i < a->ncoll; i++)
        if (a->coll[i].pp_len != b->coll[i].pp_len || memcmp(a->coll[i].pp, b->coll[i].pp, a->coll[i].pp_len)) return false;
    return true;
}
static void free_dev(tt_hid_dev *d) { for (int i = 0; i < d->ncoll; i++) free(d->coll[i].pp); free(d->coll); free(d); }

static uint64_t g_refresh_gen = 0;   /* atomic monotonic refresh start counter */
static uint64_t g_published_gen = 0; /* protected by devs_lock: latest published start generation */
int tt_hid_refresh(void)
{
    pthread_once(&root_once, root_init);
    bool force_scan = hid_drain_inotify_dirty();
    uint64_t dirty_snap = __atomic_load_n(&hid_dirty_gen, __ATOMIC_ACQUIRE);
    if (!force_scan && dirty_snap == __atomic_load_n(&hid_clean_gen, __ATOMIC_ACQUIRE) && hid_si_unchanged())
        return tt_hid_count();
    uint64_t my_gen = __atomic_add_fetch(&g_refresh_gen, 1, __ATOMIC_ACQ_REL);
    tt_si_source cur_si = hid_si_source_now();
    std::vector<std::string> names;
    if (DIR *dir = opendir(root_sys)) {
        struct dirent *e;
        while ((e = readdir(dir))) {
            if (!strncmp(e->d_name, "hidraw", 6)) {
                std::string nm;
                if (!tt::try_str_reserve(nm, strlen(e->d_name)) || !tt::try_vec_grow(names, names.size() + 1)) continue;
                nm.assign(e->d_name);
                names.push_back(std::move(nm));
            }
        }
        closedir(dir);
    }
    std::sort(names.begin(), names.end(), [](const std::string &a, const std::string &b) { return atoi(a.c_str() + 6) < atoi(b.c_str() + 6); });
    /* Cache parsed report_descriptor + sysfs metadata for already-present (sysname, syspath) bindings
     * so repeated rescans only invoke scan_one() for newly plugged or reconnected devices. */
    struct Probe { std::string name, syspath; size_t cached_idx = SIZE_MAX; };
    std::vector<Probe> probes;
    if (!tt::try_vec_grow(probes, names.size())) return tt_hid_count();
    for (auto &n : names) {
        char pbuf[PATH_MAX];
        snprintf(pbuf, sizeof pbuf, "%s/%s", root_dev, n.c_str());
        if (!exists(pbuf)) continue;
        snprintf(pbuf, sizeof pbuf, "%s/%s/device", root_sys, n.c_str());
        if (char *real = realpath(pbuf, nullptr)) {
            std::string sp;
            if (tt::try_str_reserve(sp, strlen(real))) {
                sp.assign(real);
                probes.push_back({ std::move(n), std::move(sp), SIZE_MAX });
            }
            free(real);
        }
    }
    tt_si_policy pol;
    if (!probes.empty()) tt_si_load_policy(pol);
    std::vector<size_t> to_scan_idx;
    if (!tt::try_vec_grow(to_scan_idx, probes.size())) return tt_hid_count();
    {
        tt::SysvScopedLock l(devs_lock);
        if (my_gen < g_published_gen) return (int)devs.size();
        for (size_t pi = 0; pi < probes.size(); pi++) {
            auto &pr = probes[pi];
            for (size_t i = 0; i < devs.size(); i++) {
                if (!devs[i]->evdev && __atomic_load_n(&devs[i]->present, __ATOMIC_RELAXED) &&
                    !strcmp(devs[i]->sysname, pr.name.c_str()) && !strcmp(devs[i]->syspath, pr.syspath.c_str())) {
                    pr.cached_idx = i;
                    break;
                }
            }
            if (pr.cached_idx == SIZE_MAX) to_scan_idx.push_back(pi);
        }
    }
    std::vector<tt_hid_dev *> found;
    if (tt::try_vec_grow(found, to_scan_idx.size())) {
        for (size_t pi : to_scan_idx) if (tt_hid_dev *d = scan_one(probes[pi].name.c_str(), pol)) found.push_back(d);
    }
    int count = 0;
    bool published = false;
    {
        tt::SysvScopedLock l(devs_lock);
        std::vector<uint8_t> seen;
        if (my_gen >= g_published_gen && tt::try_vec_grow(seen, devs.size() + found.size())) {
            g_published_gen = my_gen;
            published = true;
            seen.assign(devs.size(), 0);
            for (const auto &pr : probes) {
                if (pr.cached_idx >= devs.size() || seen[pr.cached_idx]) continue;
                tt_hid_dev *d = devs[pr.cached_idx];
                if (!tt_si_device_hidden(pol, TT_SI_HIDRAW, d->vid, d->pid, d->name, hid_is_game_controller(d))) {
                    seen[pr.cached_idx] = 1;
                    char node[sizeof d->node];
                    snprintf(node, sizeof node, "%s/%s", root_dev, pr.name.c_str());
                    if (strcmp(d->node, node) != 0)
                        __atomic_store_n(&d->eacces_logged, false, __ATOMIC_RELAXED);
                    snprintf(d->node, sizeof d->node, "%s", node);
                    snprintf(d->sysname, sizeof d->sysname, "%s", pr.name.c_str());
                    __atomic_store_n(&d->present, true, __ATOMIC_RELEASE);
                }
            }
            for (tt_hid_dev *&f : found) {
                size_t match = devs.size();
                for (size_t i = 0; i < devs.size(); i++) if (!seen[i] && !devs[i]->evdev && same_dev(devs[i], f)) { match = i; break; }
                if (match < devs.size()) {
                    seen[match] = 1;
                    tt_hid_dev *d = devs[match];
                    if (strcmp(d->node, f->node) != 0)
                        __atomic_store_n(&d->eacces_logged, false, __ATOMIC_RELAXED);
                    snprintf(d->node, sizeof d->node, "%s", f->node);   /* hidrawN may change on reconnect */
                    snprintf(d->sysname, sizeof d->sysname, "%s", f->sysname);
                    __atomic_store_n(&d->present, true, __ATOMIC_RELEASE);
                } else if (tt::try_vec_grow(devs, devs.size() + 1) && tt::try_vec_grow(seen, seen.size() + 1)) {
                    devs.push_back(f);
                    seen.push_back(1);
                    f = nullptr;
                }
            }
            for (size_t i = 0; i < devs.size(); i++)
                if (!seen[i] && !devs[i]->evdev) __atomic_store_n(&devs[i]->present, false, __ATOMIC_RELEASE);
            if (!force_scan) {
                uint64_t prev = __atomic_load_n(&hid_clean_gen, __ATOMIC_RELAXED);
                while (dirty_snap > prev && !__atomic_compare_exchange_n(&hid_clean_gen, &prev, dirty_snap, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
            }
        }
        count = (int)devs.size();
    }
    if (published) {
        tt::SysvScopedLock l(hid_ino_lock);
        if (my_gen >= hid_last_si_gen) {
            hid_last_si = std::move(cur_si);
            hid_has_last_si = true;
            hid_last_si_gen = my_gen;
        }
    }
    for (tt_hid_dev *f : found) if (f) free_dev(f);
    return count;
}
static std::unordered_map<int, uint32_t> evdev_joy_ids;   /* devs_lock: tt_hid_dev index -> current tt_joy_info::id */
uint16_t tt_hid_pad_usage(const tt_joy_info *j) { return tt_joy_bit(j->keys, BTN_GAMEPAD) ? 5 : 4; }
void tt_hid_pads(const tt_hid_pad *pads, int n, int *dev)
{
    if (n < 0) n = 0;
    tt_si_policy pol;
    if (n) tt_si_load_policy(pol);
    std::vector<tt_hid_dev *> made;
    if (n > 0) {
        if (!tt::try_vec_grow(made, (size_t)n)) {
            for (int i = 0; i < n; i++) dev[i] = -1;
            return;
        }
        made.assign((size_t)n, nullptr);
    }
    for (int i = 0; i < n; i++) {
        const tt_joy_info &j = *pads[i].joy;
        const tt_hid_dev *raw = pads[i].raw_hid >= 0 ? tt_hid_get(pads[i].raw_hid) : nullptr;
        dev[i] = -1;
        uint16_t vid, pid, ver;
        tt_hid_pad_ids(raw, j.vendor, j.product, j.version, &vid, &pid, &ver);
        const char *hname = *j.name ? j.name : (raw ? raw->name : "");
        if (tt_si_device_hidden(pol, TT_SI_HIDRAW, vid, pid, hname, true)) continue;
        uint16_t usage = tt_hid_pad_usage(&j);
        if (raw) {
            for (int c = 0; c < raw->ncoll; c++)
                if (raw->coll[c].usage_page == 1 && (raw->coll[c].usage == 4 || raw->coll[c].usage == 5 || raw->coll[c].usage == 8)) {
                    usage = raw->coll[c].usage;
                    break;
                }
        }
        tt_joy_layout l;
        tt_joy_layout_of(&j, &l);
        tt_pad_layout play;
        tt_pad_layout_of(&j, &play, vid);
        tt_hid_dev *d = tt::zalloc<tt_hid_dev>();
        if (!d) continue;
        d->coll = tt::zalloc<tt_hid_coll>(1);
        if (!d->coll || !tt_hid_describe_pad(usage, l, play, d->coll)) { free_dev(d); continue; }
        d->ncoll = 1;
        d->evdev = true;
        d->bus = raw && raw->bus ? raw->bus : j.bustype;
        d->vid = vid; d->pid = pid; d->ver = ver;
        d->iface = -1;
        d->if_class[0] = 3;
        snprintf(d->name, sizeof d->name, "%s", hname);
        snprintf(d->product, sizeof d->product, "%s", raw && *raw->product ? raw->product : hname);
        if (raw) {
            snprintf(d->manufacturer, sizeof d->manufacturer, "%s", raw->manufacturer);
            snprintf(d->serial, sizeof d->serial, "%s", raw->serial);
        }
        d->hash = pads[i].hash; d->usb_hash = pads[i].container;
        made[(size_t)i] = d;
    }
    tt::SysvScopedLock l(devs_lock);
    for (int i = 0; i < n; i++) {
        tt_hid_dev *d = made[(size_t)i];
        if (!d) continue;
        for (size_t k = 0; k < devs.size() && dev[i] < 0; k++)
            if (devs[k]->evdev && devs[k]->hash == d->hash && devs[k]->ver == d->ver && same_dev(devs[k], d)) dev[i] = (int)k;
        if (dev[i] >= 0) {
            free_dev(d);
            if (evdev_joy_ids.find(dev[i]) != evdev_joy_ids.end() || tt::try_hash_insert_probe(evdev_joy_ids))
                evdev_joy_ids[dev[i]] = pads[i].joy->id;
        } else if (tt::try_vec_grow(devs, devs.size() + 1) && tt::try_hash_insert_probe(evdev_joy_ids)) {
            dev[i] = (int)devs.size();
            devs.push_back(d);
            evdev_joy_ids[dev[i]] = pads[i].joy->id;
        } else {
            free_dev(d);
        }
    }
    for (size_t k = 0; k < devs.size(); k++)
        if (devs[k]->evdev) __atomic_store_n(&devs[k]->present, std::find(dev, dev + n, (int)k) != dev + n, __ATOMIC_RELEASE);
}
tt_hid_dev *tt_hid_get(int i) { tt::SysvScopedLock l(devs_lock); return i >= 0 && (size_t)i < devs.size() ? devs.data()[i] : nullptr; }
int tt_hid_count(void) { tt::SysvScopedLock l(devs_lock); return (int)devs.size(); }
bool tt_hid_copy_node(int i, char *out, size_t out_sz, bool *present)
{
    tt::SysvScopedLock l(devs_lock);
    if (i < 0 || i >= (int)devs.size()) return false;
    tt_hid_dev *d = devs[i];
    if (present) *present = __atomic_load_n(&d->present, __ATOMIC_ACQUIRE);
    if (out && out_sz) snprintf(out, out_sz, "%s", d->node);
    return true;
}

/* ================================================================== device handles */

constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_NOT_CONNECTED = 0xC000009D;

struct tt_hidh {
    int dev, coll;
    tt_object *obj;                  /* not owned: the handle owns us */
    int fd;                          /* -1: opened without access (queries only) */
    bool numbered;
    uint16_t len[3];
    uint16_t rlen[3][256];
    uint8_t ids[3][32];
    pthread_mutex_t m;
    pthread_cond_t c;
    uint8_t *ring;                   /* nbuf reports of len[0] bytes */
    uint32_t nbuf, head, count;
    ULONG poll_freq_msec;
    using apc_t = void (WINAPI *)(DWORD, DWORD, void *);
    /* Inline SBO report buffer (zero heap alloc for <=256 B HID reports; dynamic overflow for larger). */
    struct HidBuf {
        static constexpr uint32_t kSbo = 256;
        uint32_t len = 0;
        uint8_t sbo[kSbo];
        std::vector<uint8_t> big;
        HidBuf() = default;
        HidBuf(const HidBuf &o) : len(o.len), big(o.big) { if (len && len <= kSbo) memcpy(sbo, o.sbo, len); }
        HidBuf(HidBuf &&o) noexcept : len(o.len), big(std::move(o.big)) { if (len && len <= kSbo) memcpy(sbo, o.sbo, len); o.len = 0; }
        HidBuf &operator=(const HidBuf &o) {
            if (this != &o) { len = o.len; big = o.big; if (len && len <= kSbo) memcpy(sbo, o.sbo, len); }
            return *this;
        }
        HidBuf &operator=(HidBuf &&o) noexcept {
            if (this != &o) { len = o.len; big = std::move(o.big); if (len && len <= kSbo) memcpy(sbo, o.sbo, len); o.len = 0; }
            return *this;
        }
        uint8_t *data() { return len <= kSbo ? sbo : big.data(); }
        const uint8_t *data() const { return len <= kSbo ? sbo : big.data(); }
        uint32_t size() const { return len; }
        bool alloc(uint32_t n) {
            if (n <= kSbo) { big.clear(); len = n; return true; }
            if (!tt::try_vec_grow(big, n)) return false;
            big.resize(n);
            len = n;
            return true;
        }
    };
    struct pend {
        void *ov; uint8_t *buf; uint64_t issuer /* tt_issuer() */; bool busy; apc_t apc; tt_thread *apc_th;
        uint64_t seq = 0; HidBuf data = {};   /* (writes) */
    };
    std::deque<pend> pending;
    std::deque<pend> writes;         /* overlapped output reports; the writer is sending the first */
    tt::TryBuf read_buf;             /* preallocated before starting reader() so reader never allocates */
    uint64_t wseq;
    bool usb, sock;                  /* write() waits for a USB transfer; a test root's socket */
    pthread_cond_t wc;
    pthread_t wth;
    bool wth_started, wstop;
    uint64_t wend;                   /* with wstop: tt_monotonic_100ns() from which no further report is sent */
    struct sync {
        tt_object *obj;
        tt_hidh *h;
        uint64_t issuer;
        bool cancelled;
        bool linked;
        int refs;
        sync *next_drop;
    };
    std::vector<sync *> syncs;
    /* Atomic-fast-path completion fence (avoids re-acquiring h->m per HID report when no cancel/close waits). */
    struct HidCompleting {
        uint32_t under_way = 0, waiters = 0;
        pthread_mutex_t *wait_m = nullptr;

        static void undo_waiter(void *arg)
        {
            auto *self = static_cast<HidCompleting *>(arg);
            if (!self) return;
            pthread_mutex_t *m = __atomic_load_n(&self->wait_m, __ATOMIC_ACQUIRE);
            if (!m) return;
            tt::PlainLock l(*m);
            if (self->waiters) __atomic_sub_fetch(&self->waiters, 1u, __ATOMIC_RELEASE);
        }
        void begin()
        {
            tt_nosuspend_enter();
            __atomic_add_fetch(&under_way, 1u, __ATOMIC_RELAXED);
        }
        void end_locked(pthread_cond_t *c)
        {
            if (__atomic_sub_fetch(&under_way, 1u, __ATOMIC_SEQ_CST) == 0 &&
                __atomic_load_n(&waiters, __ATOMIC_SEQ_CST) != 0)
                pthread_cond_broadcast(c);
            tt_nosuspend_leave();
        }
        void end_unlocked(pthread_cond_t *c, pthread_mutex_t *m)
        {
            if (__atomic_sub_fetch(&under_way, 1u, __ATOMIC_SEQ_CST) == 0 &&
                __builtin_expect(__atomic_load_n(&waiters, __ATOMIC_SEQ_CST) != 0, 0)) {
                pthread_mutex_lock(m);
                if (__atomic_load_n(&under_way, __ATOMIC_RELAXED) == 0 && waiters)
                    pthread_cond_broadcast(c);
                pthread_mutex_unlock(m);
            }
            tt_nosuspend_leave();
        }
        void wait(pthread_cond_t *c, pthread_mutex_t *m)
        {
            while (__atomic_load_n(&under_way, __ATOMIC_ACQUIRE) && !tt_process_only_exiter()) {
                pthread_mutex_unlock(m);
                {
                    tt::UnwindUndo u(nullptr, undo_waiter, /*at_end=*/true);
                    pthread_mutex_lock(m);
                    if (__atomic_load_n(&under_way, __ATOMIC_ACQUIRE) && !tt_process_only_exiter()) {
                        __atomic_store_n(&wait_m, m, __ATOMIC_RELEASE);
                        __atomic_add_fetch(&waiters, 1u, __ATOMIC_SEQ_CST);
                        u.held(this);
                        while (__atomic_load_n(&under_way, __ATOMIC_SEQ_CST) && !tt_process_only_exiter())
                            tt_cond_wait_look(c, m);
                        __atomic_sub_fetch(&waiters, 1u, __ATOMIC_RELEASE);
                        u.end();
                    }
                    pthread_mutex_unlock(m);
                }
                pthread_mutex_lock(m);
            }
        }
    };
    bool dead, stop;
    HidCompleting completing;
    int stop_fd;
    pthread_t th;
    bool th_started;
    bool can_read, ev_write;         /* evdev-only pad handles: fed by evdev_on_joy instead of hidraw fd */
    struct evdev_state {
        uint32_t joy_id = 0;
        tt_joy_info info = {};
        tt_joy_layout layout = {};
        tt_pad_layout play = {};
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1] = {};
        uint64_t seen_abs = 0;
        uint8_t seen_keys[KEY_CNT / 8 + 1] = {};
        bool synced = false;
        uint8_t last[TT_HID_PAD_REPORT_MAX] = {};
        size_t last_len = 0;
    } *ev;
};
static_assert(ABS_CNT <= 64, "evdev_state::seen_abs");
typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } OVL;
/* the open handles, for CancelSynchronousIo and thread exits (as xusb.cpp); lock order: hid_list.lock, then h->m */
static struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt_hidh *> handles;
    int open;                        /* (atomic) thread exits skip the lock while there are none */
    int ev_open;                     /* (atomic) evdev_on_joy skips the lock while there are no evdev readers */
} hid_list;

static bool has_id(const uint8_t *set, unsigned id) { return set[id / 8] & (1 << (id % 8)); }

extern void tt_complete_io_apc(tt_thread *th, void (WINAPI *apc)(DWORD, DWORD, void *), void *ov, DWORD nt_status, DWORD bytes);

static void hid_finish_pend(tt_object *o, const tt_hidh::pend &p, DWORD st, DWORD len)
{
    if (p.apc) tt_complete_io_apc(p.apc_th, p.apc, p.ov, st, len);
    else tt_overlapped_complete(o, p.ov, st, len, false);
    if (p.busy) {
        tt_obj_lock(o);
        if (__atomic_sub_fetch(&o->nt_busy, 1, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(o);
        tt_obj_unlock(o);
    }
}
static void hid_drain_in_flight(tt_hidh *h)
{
    pthread_mutex_lock(&h->m);
    h->completing.wait(&h->c, &h->m);
    pthread_mutex_unlock(&h->m);
}
/* takes one input report, with the report ID first (0 without IDs), into buf (cap + 1 bytes), filled up with zeros to len.
 * 1: report ready, 0: EAGAIN (none available), 2: report of another collection, -1: unplugged */
static int take_report_ex(int fd, bool numbered, const uint8_t *ids, uint32_t len, uint8_t *buf, size_t cap, bool nb_sock)
{
    uint8_t *dst = numbered ? buf : buf + 1;
    ssize_t r;
    if (nb_sock) {
        do r = recv(fd, dst, cap, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
    } else {
        do r = read(fd, dst, cap); while (r < 0 && errno == EINTR);
    }
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (r <= 0) return -1;
    if (!numbered) { buf[0] = 0; r++; }
    if (!has_id(ids, buf[0])) return 2;
    if ((uint32_t)r < len) memset(buf + r, 0, len - (size_t)r);
    return 1;
}
/* the reader thread (native: no TEB, no Windows calls besides overlapped completion) */
static void *reader(void *arg)
{
    tt_hidh *h = (tt_hidh *)arg;
    uint8_t *buf = h->read_buf.bytes();
    size_t cap = h->read_buf.size() > 0 ? h->read_buf.size() - 1u : 0u;
    struct stat fd_st;
    bool have_st = (fstat(h->fd, &fd_st) == 0);
    bool is_sock = h->sock || (have_st && S_ISSOCK(fd_st.st_mode));
    bool fd_nonblock = false;
    if (!is_sock && have_st && S_ISCHR(fd_st.st_mode)) {
        int fl = fcntl(h->fd, F_GETFL, 0);
        if (fl >= 0 && ((fl & O_NONBLOCK) || fcntl(h->fd, F_SETFL, fl | O_NONBLOCK) == 0))
            fd_nonblock = true;
    }
    bool eof = false;
    for (; !eof;) {
        struct pollfd pf[2] = { { h->fd, POLLIN, 0 }, { h->stop_fd, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (pf[1].revents) break;
        uint32_t L = h->len[0];
        int max_burst = (fd_nonblock || is_sock) ? 16 : 1;
        for (int burst = 0; burst < max_burst; burst++) {
            if (burst > 0 && __atomic_load_n(&h->stop, __ATOMIC_RELAXED)) { eof = true; break; }
            int r = take_report_ex(h->fd, h->numbered, h->ids[0], L, buf, cap, burst > 0 && is_sock);
            if (r < 0) { eof = true; break; }
            if (r == 0) break;
            if (r == 2) continue;
            pthread_mutex_lock(&h->m);
            if (!h->pending.empty()) {
                tt_hidh::pend p = std::move(h->pending.front());
                h->pending.pop_front();
                h->completing.begin();
                pthread_mutex_unlock(&h->m);
                if (tt_poke_copy(p.buf, buf, L))
                    hid_finish_pend(h->obj, p, 0, L);
                else
                    hid_finish_pend(h->obj, p, (DWORD)STATUS_ACCESS_VIOLATION, 0);
                h->completing.end_unlocked(&h->c, &h->m);
                continue;
            }
            if (h->count == h->nbuf) { h->head = (h->head + 1) % h->nbuf; h->count--; }   /* full: drop the oldest */
            memcpy(h->ring + ((h->head + h->count) % h->nbuf) * L, buf, L);
            h->count++;
            if (!h->syncs.empty()) {
                if (__atomic_load_n(&h->completing.waiters, __ATOMIC_RELAXED)) pthread_cond_broadcast(&h->c);
                else pthread_cond_signal(&h->c);
            }
            pthread_mutex_unlock(&h->m);
        }
    }
    pthread_mutex_lock(&h->m);
    h->dead = true;
    bool stopping = h->stop;
    bool had_pend = !h->pending.empty();
    if (had_pend) h->completing.begin();
    pthread_cond_broadcast(&h->c);
    while (!h->pending.empty()) {
        tt_hidh::pend p = std::move(h->pending.front());
        h->pending.pop_front();
        pthread_mutex_unlock(&h->m);
        hid_finish_pend(h->obj, p, stopping ? ST_CANCELLED : ST_NOT_CONNECTED, 0);
        pthread_mutex_lock(&h->m);
        stopping = h->stop;
    }
    pthread_mutex_unlock(&h->m);
    if (had_pend) h->completing.end_unlocked(&h->c, &h->m);
    return NULL;
}

/* joystick batch listener feeding open evdev-only HID handles (runs on xinput thread off xi.lock
 * for EV_ABS/EV_KEY/EV_SYN batches; acquires hid_list.lock -> h->m once per batch; completions always
 * run after dropping all locks) */
static void evdev_on_joy_batch(void *, const tt_joy_event *evs, size_t nevs)
{
    if (!nevs || !__atomic_load_n(&hid_list.ev_open, __ATOMIC_RELAXED)) return;
    struct ev_done { tt_object *obj; tt_hidh *h; tt_hidh::pend p; DWORD st; uint8_t data[TT_HID_PAD_REPORT_MAX]; size_t data_len; };
    ev_done sbo[4];
    size_t nsbo = 0;
    std::vector<ev_done> extra;
    auto can_push_done = [&]() {
        return nsbo < 4 || tt::try_vec_grow(extra, extra.size() + 1u);
    };
    auto push_done = [&](tt_object *obj, tt_hidh *h, tt_hidh::pend &&p, DWORD st, const uint8_t *rep, size_t n) {
        ev_done *slot = nsbo < 4 ? &sbo[nsbo++] : &extra.emplace_back();
        slot->obj = obj; slot->h = h; slot->p = std::move(p); slot->st = st; slot->data_len = n;
        if (n) memcpy(slot->data, rep, n);
    };
    {
        tt::SysvScopedLock l(hid_list.lock);
        for (tt_hidh *h : hid_list.handles) {
            if (!h->ev) continue;
            bool match = false;
            for (size_t k = 0; k < nevs; k++) if (evs[k].id == h->ev->joy_id) { match = true; break; }
            if (!match) continue;
            pthread_mutex_lock(&h->m);
            for (size_t k = 0; k < nevs; k++) {
                const tt_joy_event &e = evs[k];
                if (e.id != h->ev->joy_id) continue;
                int type = e.type, code = e.code, v = e.value;
                if (type < 0) {
                    h->dead = true;
                    size_t pw = 0;
                    for (size_t i = 0; i < h->pending.size(); i++) {
                        if (can_push_done() && tt_object_try_ref(h->obj)) {
                            h->completing.begin();
                            push_done(h->obj, h, std::move(h->pending[i]), ST_NOT_CONNECTED, nullptr, 0);
                        } else {
                            if (pw != i) h->pending[pw] = std::move(h->pending[i]);
                            pw++;
                        }
                    }
                    h->pending.erase(h->pending.begin() + (ptrdiff_t)pw, h->pending.end());
                    pthread_cond_broadcast(&h->c);
                } else if (h->dead) {
                    continue;
                } else if (type == EV_ABS && code >= 0 && code < ABS_CNT) {
                    h->ev->abs[code] = v;
                    h->ev->seen_abs |= 1ull << code;
                } else if (type == EV_KEY && code >= 0 && code < KEY_CNT) {
                    uint8_t bit = (uint8_t)(1u << (code % 8));
                    if (v) h->ev->keys[code / 8] |= bit; else h->ev->keys[code / 8] &= (uint8_t)~bit;
                    h->ev->seen_keys[code / 8] |= bit;
                } else if (type == EV_SYN && h->ev->synced) {
                    uint8_t rep[TT_HID_PAD_REPORT_MAX];
                    size_t n = tt_hid_pad_report(h->ev->info, h->ev->layout, h->ev->play, h->ev->abs, h->ev->keys, h->len[0], rep, sizeof rep);
                    if (n && (h->ev->last_len != n || memcmp(h->ev->last, rep, n) != 0)) {
                        memcpy(h->ev->last, rep, n);
                        h->ev->last_len = n;
                        if (!h->pending.empty() && can_push_done() && tt_object_try_ref(h->obj)) {
                            tt_hidh::pend p = std::move(h->pending.front());
                            h->pending.pop_front();
                            h->completing.begin();
                            push_done(h->obj, h, std::move(p), 0, rep, n);
                        } else {
                            if (h->count == h->nbuf) { h->head = (h->head + 1) % h->nbuf; h->count--; }
                            memcpy(h->ring + ((h->head + h->count) % h->nbuf) * h->len[0], rep, n);
                            h->count++;
                            if (!h->syncs.empty()) {
                                if (h->completing.waiters) pthread_cond_broadcast(&h->c);
                                else pthread_cond_signal(&h->c);
                            }
                        }
                    }
                }
            }
            pthread_mutex_unlock(&h->m);
        }
    }
    auto finish = [](ev_done &d) {
        DWORD st = d.st, len = 0;
        if (!st) {
            if (tt_poke_copy(d.p.buf, d.data, d.data_len)) len = (DWORD)d.data_len;
            else st = (DWORD)STATUS_ACCESS_VIOLATION;
        }
        hid_finish_pend(d.obj, d.p, st, len);
        d.h->completing.end_unlocked(&d.h->c, &d.h->m);
        tt_object_release(d.obj);
    };
    for (size_t i = 0; i < nsbo; i++) finish(sbo[i]);
    for (auto &d : extra) finish(d);
}
static void ensure_evdev_listener()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { tt_joy_listen_batch(evdev_on_joy_batch, nullptr); });
}

static DWORD xfer_errno(int e) { return e == ENODEV || e == EPIPE || e == ESHUTDOWN || e == ENOTCONN ? 1167 /* ERROR_DEVICE_NOT_CONNECTED */ : e == ETIMEDOUT ? 121 /* ERROR_SEM_TIMEOUT */ : 31 /* ERROR_GEN_FAILURE */; }
/* sends the overlapped output reports of a USB device in their order. write() comes back when the transfer is over: a
 * polling interval of the device, up to 5 s when it hangs (bug: the program's thread waited for it) */
static void *writer(void *arg)
{
    tt_hidh *h = (tt_hidh *)arg;
    tt_hidh::HidBuf data;
    pthread_mutex_lock(&h->m);
    for (;;) {
        while (h->writes.empty() && !h->wstop) pthread_cond_wait(&h->wc, &h->m);
        if (h->writes.empty()) break;
        uint64_t seq = h->writes.front().seq;
        data = std::move(h->writes.front().data);
        pthread_mutex_unlock(&h->m);
        ssize_t r;
        do r = write(h->fd, data.data(), data.size()); while (r < 0 && errno == EINTR);
        int er = r < 0 ? errno : 0;
        if (er && __builtin_expect(tt_debug, 0)) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned hid_wr_n[64];
            if (tt_trace_budget(&hid_wr_n[(unsigned)er % 64u], "hid write failures"))
                TT_TRACE("hid: write: %s\n", strerror(er));
        }
        DWORD e = er ? xfer_errno(er) : 0;
        DWORD st = !e ? 0 : e == 1167 ? ST_NOT_CONNECTED : e == 121 ? 0xC00000B5u /* STATUS_IO_TIMEOUT */ : 0xC0000001u /* STATUS_UNSUCCESSFUL */;
        pthread_mutex_lock(&h->m);
        if (!h->writes.empty() && h->writes.front().seq == seq) {   /* else cancelled meanwhile */
            tt_hidh::pend p = std::move(h->writes.front());
            h->writes.pop_front();
            h->completing.begin();
            pthread_mutex_unlock(&h->m);
            hid_finish_pend(h->obj, p, st, e ? 0 : (DWORD)h->len[1]);
            pthread_mutex_lock(&h->m);
            h->completing.end_locked(&h->c);
        }
        if (h->wstop && (e || tt_monotonic_100ns() >= h->wend)) break;   /* closing: a dead device, or one slower than the program */
    }
    pthread_mutex_unlock(&h->m);
    return NULL;
}
/* how long the last CloseHandle goes on sending: 5 s, what the kernel gives one transfer. TITANIA_TEST_HID_CLOSE_MS (with
 * TITANIA_TEST_HOOKS=1): so many ms */
static uint64_t close_send_100ns()
{
    static const uint64_t t = [] {
        const char *hooks = getenv("TITANIA_TEST_HOOKS"), *ms = getenv("TITANIA_TEST_HID_CLOSE_MS");
        return (hooks && !strcmp(hooks, "1") && ms ? strtoull(ms, NULL, 10) : 5000ull) * 10000u;
    }();
    return t;
}
/* Nested NoStop + tt_ns_blocked so blocking teardown joins/drains cannot be unwound by TerminateThread
 * while SuspendThread/ExitProcess get immediate susp_in=4 acks without deadlocking. */
struct HidNsBlocked {
    tt::NoStop ns;
    HidNsBlocked() { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend(); }
    ~HidNsBlocked() { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST); }
};

/* the last CloseHandle: the reports written before still go out (they had, before the writer), as far as the time allows.
 * What is left in h->writes is the caller's to end */
static void hid_stop_writer(tt_hidh *h)
{
    tt::NoStop ns;
    pthread_t wth{};
    bool runs = false;
    pthread_mutex_lock(&h->m);
    if (h->wth_started) {
        runs = true;
        wth = h->wth;
        h->wth_started = false;
    }
    h->wstop = true;
    h->wend = tt_monotonic_100ns() + close_send_100ns();
    pthread_cond_signal(&h->wc);
    pthread_mutex_unlock(&h->m);
    if (!runs) return;
    HidNsBlocked b;
    pthread_join(wth, NULL);
}

static int open_node(const char *node, int mode)
{
    int fd;
    do { fd = open(node, mode | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd >= 0 || errno != ENXIO) return fd;
    struct stat st;   /* test roots: a SOCK_SEQPACKET socket stands in for the hidraw node */
    if (stat(node, &st) || !S_ISSOCK(st.st_mode)) { errno = ENXIO; return -1; }
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un a = {}; a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", node);
    if (fd >= 0) {
        int cr;
        do { cr = connect(fd, (struct sockaddr *)&a, sizeof a); } while (cr < 0 && errno == EINTR);
        if (cr) { int e = errno; close(fd); errno = e; return -1; }
    }
    return fd;
}

int tt_hid_open_node(int dev)
{
    char node[512];
    bool present = false;
    if (!tt_hid_copy_node(dev, node, sizeof node, &present) || !present) { errno = ENOENT; return -1; }
    return open_node(node, O_RDONLY);
}
int tt_hid_read_node(int fd, int dev, const tt_hid_coll &c, uint8_t *buf)
{
    int r = take_report_ex(fd, tt_hid_get(dev)->numbered, c.ids[0], c.len[0], buf, TT_HID_REPORT_MAX - 1, false);
    return r == 1 ? 1 : (r < 0 ? -1 : 0);
}

/* CONF-14: synthetic mouse/keyboard HID descriptors backing virtual K_HID nodes (di < 0) so CreateFile
 * with access 0 / 0x80 / GENERIC_WRITE + HidD_GetAttributes / HidD_GetPreparsedData work like Win11 26100. */
static WINAPI tt_hid_dev *virtual_hid_dev(int coll)
{
    if (coll != 1 && coll != 2) return nullptr;
    static pthread_mutex_t vmu = PTHREAD_MUTEX_INITIALIZER;
    static tt_hid_dev vdev[2];
    static tt_hid_coll vcoll[2];
    static bool vinit[2];
    int idx = coll - 1;
    if (__atomic_load_n(&vinit[idx], __ATOMIC_ACQUIRE)) return &vdev[idx];
    tt::SysvScopedLock l(vmu);
    if (!vinit[idx]) {
        /* Standard USB HID boot mouse (50 B) and boot keyboard (63 B) report descriptors. */
        static const uint8_t mouse_rd[] = {
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
            0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
            0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
            0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
            0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0
        };
        static const uint8_t kbd_rd[] = {
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0,
            0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08,
            0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05,
            0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02,
            0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06, 0x75, 0x08,
            0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65,
            0x81, 0x00, 0xC0
        };
        tt_hid_dev &d = vdev[idx];
        memset(&d, 0, sizeof d);
        d.vid = 0x045E;
        d.pid = idx == 0 ? 0x00CB : 0x0750;
        d.ver = 0x0100;
        d.iface = -1;
        snprintf(d.manufacturer, sizeof d.manufacturer, "%s", "Microsoft");
        snprintf(d.product, sizeof d.product, "%s", idx == 0 ? "HID-compliant mouse" : "HID Keyboard Device");
        d.present = true;
        d.ncoll = 1;
        d.coll = &vcoll[idx];
        memset(&vcoll[idx], 0, sizeof vcoll[idx]);
        if (idx == 0) hid_parse_collection(mouse_rd, sizeof mouse_rd, 0, &vcoll[0]);
        else          hid_parse_collection(kbd_rd, sizeof kbd_rd, 0, &vcoll[1]);
        __atomic_store_n(&vinit[idx], true, __ATOMIC_RELEASE);
    }
    return &vdev[idx];
}

static inline tt_hid_dev *hid_dev_of(const tt_hidh *h, tt_hid_coll **out_coll = nullptr)
{
    tt_hid_dev *d = h->dev < 0 ? virtual_hid_dev(h->coll) : tt_hid_get(h->dev);
    if (out_coll) *out_coll = d ? &d->coll[h->dev < 0 ? 0 : h->coll] : nullptr;
    return d;
}

static inline bool is_rawinput_sys_hid(const char *path)
{
    size_t plen = strlen(path);
    return plen > 39 &&
           (!strcasecmp(path + plen - 39, "#{378de44c-56ef-11d1-bc8c-00a0c91405dd}") ||
            !strcasecmp(path + plen - 39, "#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"));
}

HANDLE tt_hid_open(const char *path, DWORD access, DWORD flags)
{
    if (strncasecmp(path, "\\\\?\\hid#", 8) && strncasecmp(path, "\\\\.\\hid#", 8)) return NULL;
    int di, ci;
    if (!tt_hid_path_lookup(path, &di, &ci)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    bool rd = access & (GENERIC_READ | GENERIC_ALL | 1), wr = access & (GENERIC_WRITE | GENERIC_ALL | 2);
    bool raw_sys = is_rawinput_sys_hid(path);
    tt_hid_dev *d = nullptr;
    tt_hid_coll *c = nullptr;
    uint32_t ev_joy_id = 0;
    std::unique_ptr<tt_joy_info> ev_ji;
    int fd = -1;
    if (di < 0) {
        /* CONF-14 (Win11 26100 RUN21 EJ 6): mouse/keyboard rawinput HID nodes open with access 0,
         * 0x80 (FILE_READ_ATTRIBUTES) or GENERIC_WRITE, while GENERIC_READ fails with ERROR_ACCESS_DENIED. */
        d = virtual_hid_dev(ci);
        if (!d || rd) {
            tt_set_last_error((rd || wr) ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        c = &d->coll[0];
    } else {
        if (raw_sys && rd) {
            /* Win11 26100: kernel owns mouse/keyboard exclusively; GENERIC_READ fails with ERROR_ACCESS_DENIED. */
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
        d = tt_hid_get(di);
        char node[512];
        bool present = false;
        if (!d || !tt_hid_copy_node(di, node, sizeof node, &present) || !present ||
            tt_si_device_hidden(TT_SI_HIDRAW, d->vid, d->pid, d->name, hid_is_game_controller(d)) ||
            (!d->evdev && !raw_sys && ::access(node, F_OK))) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        if (d->evdev && (rd || wr) && !raw_sys) {
            ev_ji.reset(new (std::nothrow) tt_joy_info{});
            if (!ev_ji) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return INVALID_HANDLE_VALUE;
            }
            {
                tt::SysvScopedLock l(devs_lock);
                auto it = evdev_joy_ids.find(di);
                if (it != evdev_joy_ids.end()) ev_joy_id = it->second;
            }
            if (!ev_joy_id || !tt_joy_info_of(ev_joy_id, ev_ji.get())) {
                /* Replug on the same port without a new SetupDi scan leaves evdev_joy_ids[di] stale:
                 * rescan live joysticks off-lock and match by HID path (ignoring \\?\ vs \\.\ prefix). */
                ev_joy_id = 0;
                tt_joy_list_buf js;
                int nj = js.n;
                for (int i = 0; i < nj; i++) {
                    char jp[512];
                    tt_joy_hid_path(&js[i], jp, sizeof jp);
                    if (strlen(jp) > 4 && !strcasecmp(jp + 4, path + 4)) {
                        *ev_ji = js[i];
                        ev_joy_id = js[i].id;
                        tt::SysvScopedLock l(devs_lock);
                        auto eit = evdev_joy_ids.find(di);
                        if (eit != evdev_joy_ids.end()) eit->second = ev_joy_id;
                        else if (tt::try_hash_insert_probe(evdev_joy_ids)) evdev_joy_ids.emplace(di, ev_joy_id);
                        break;
                    }
                }
            }
            if (!ev_joy_id) {
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
        }
        if (!d->evdev && (rd || wr) && !raw_sys) {
            fd = open_node(node, rd && wr ? O_RDWR : wr ? O_WRONLY : O_RDONLY);
            if (fd < 0) {
                int err = errno;
                bool is_perm = err == EACCES || err == EPERM;
                DWORD e = is_perm ? ERROR_ACCESS_DENIED : err == ENOENT || err == ENODEV ? ERROR_FILE_NOT_FOUND : tt_errno_to_win(err);
                if (__builtin_expect(tt_debug, 0) && (!is_perm || tt_debug >= 3 || !__atomic_exchange_n(&d->eacces_logged, true, __ATOMIC_RELAXED)))
                    TT_TRACE("hid: open %s: %s\n", node, strerror(err));
                tt_set_last_error(e);
                return INVALID_HANDLE_VALUE;
            }
        }
        c = &d->coll[ci];
    }
    uint8_t *ring = (uint8_t *)calloc(32, c->len[0] ? c->len[0] : 1);   /* (the reader thread writes into it) */
    if (!ring) {
        if (fd >= 0) close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    constexpr size_t pend_chunk = sizeof(tt_hidh::pend) > 512u ? sizeof(tt_hidh::pend) : 512u;
    tt_hidh *h = tt::try_alloc_probe(sizeof(tt_hidh) + 2u * (pend_chunk + 16u * sizeof(void *)))
        ? new (std::nothrow) tt_hidh() : nullptr;
    if (!h) {
        free(ring);
        if (fd >= 0) close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) {
        delete h;
        free(ring);
        if (fd >= 0) close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    h->dev = di; h->coll = ci; h->fd = fd; h->numbered = d->numbered;
    memcpy(h->len, c->len, sizeof h->len);
    memcpy(h->rlen, c->rlen, sizeof h->rlen);
    memcpy(h->ids, c->ids, sizeof h->ids);
    pthread_mutex_init(&h->m, NULL);
    pthread_cond_init(&h->c, NULL);
    pthread_cond_init(&h->wc, NULL);
    struct stat st;
    h->usb = d->iface >= 0;
    h->sock = h->usb && fd >= 0 && !fstat(fd, &st) && S_ISSOCK(st.st_mode);
    h->nbuf = 32;
    h->ring = ring;
    h->stop_fd = -1;
    o->u.file.fd = fd;
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.hid = h;
    h->obj = o;
    o->u.file.path = strdup(path);
    if (!o->u.file.path) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (fd >= 0 && rd && h->len[0]) {
        size_t rcap = std::max<size_t>(4096, h->len[0]);
        if (!h->read_buf.resize(rcap + 1u)) {
            tt_object_release(o);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
        h->stop_fd = eventfd(0, EFD_CLOEXEC);
        if (h->stop_fd >= 0) {   /* (without it the reader could never be stopped: the close hung in the join) */
            pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
            h->th_started = pthread_create(&h->th, &a, reader, h) == 0;
            pthread_attr_destroy(&a);
        }
        h->can_read = h->th_started;
    } else if (d->evdev) {
        h->ev_write = wr;
        if (rd && h->len[0]) {
            ensure_evdev_listener();
            h->ev = new (std::nothrow) tt_hidh::evdev_state();
            if (!h->ev) {
                tt_object_release(o);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return INVALID_HANDLE_VALUE;
            }
            h->ev->joy_id = ev_joy_id;
            if (ev_ji) {
                h->ev->info = *ev_ji;
                tt_joy_layout_of(ev_ji.get(), &h->ev->layout);
                tt_pad_layout_of(ev_ji.get(), &h->ev->play, d->vid);
            }
            h->can_read = true;
        }
    }
    bool listed = false;
    {
        tt::SysvScopedLock l(hid_list.lock);
        if (tt::try_vec_grow(hid_list.handles, hid_list.handles.size() + 1u)) {
            hid_list.handles.push_back(h);
            __atomic_add_fetch(&hid_list.open, 1, __ATOMIC_RELAXED);
            if (h->ev) __atomic_add_fetch(&hid_list.ev_open, 1, __ATOMIC_RELAXED);
            listed = true;
        }
    }
    if (!listed) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (h->ev) {
        int abs[ABS_CNT];
        uint8_t keys[KEY_CNT / 8 + 1];
        bool ok = tt_joy_state(ev_joy_id, abs, keys);
        pthread_mutex_lock(&h->m);
        if (!ok) {
            h->dead = true;
            pthread_cond_broadcast(&h->c);
        } else {
            bool early = h->ev->seen_abs != 0;
            for (int i = 0; i < ABS_CNT; i++) if (!(h->ev->seen_abs >> i & 1)) h->ev->abs[i] = abs[i];
            for (size_t i = 0; i < sizeof keys; i++) {
                early |= h->ev->seen_keys[i] != 0;
                h->ev->keys[i] = (uint8_t)((h->ev->keys[i] & h->ev->seen_keys[i]) | (keys[i] & ~h->ev->seen_keys[i]));
            }
            h->ev->synced = true;
            uint8_t rep[TT_HID_PAD_REPORT_MAX];
            size_t n = tt_hid_pad_report(h->ev->info, h->ev->layout, h->ev->play, h->ev->abs, h->ev->keys, h->len[0], rep, sizeof rep);
            if (n) {
                memcpy(h->ev->last, rep, n);
                h->ev->last_len = n;
                if (early) {
                    memcpy(h->ring + ((h->head + h->count) % h->nbuf) * h->len[0], rep, n);
                    h->count++;
                }
            }
        }
        pthread_mutex_unlock(&h->m);
    }
    HANDLE hh = tt_handle_alloc(o);
    if (!hh) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }   /* handle table full (unlists h) */
    tt_set_last_error(0);
    return hh;
}

void tt_hid_release(tt_object *o)
{
    tt_hidh *h = o->u.file.hid;
    if (!h) return;
    tt::NoStop ns; /* keep object_destroy atomic w.r.t. TerminateThread so threads/fds/pending I/O never leak */
    {
        tt::SysvScopedLock l(hid_list.lock);
        bool erased = false;
        for (size_t i = 0; i < hid_list.handles.size(); i++)
            if (hid_list.handles[i] == h) { hid_list.handles[i] = hid_list.handles.back(); hid_list.handles.pop_back(); erased = true; break; }
        if (erased) {
            __atomic_sub_fetch(&hid_list.open, 1, __ATOMIC_RELAXED);
            if (h->ev) __atomic_sub_fetch(&hid_list.ev_open, 1, __ATOMIC_RELAXED);
        }
    }
    if (h->ev) {
        HidNsBlocked b;
        hid_drain_in_flight(h);
    }
    if (h->th_started) {
        pthread_mutex_lock(&h->m);
        h->stop = true;
        bool th_runs = h->th_started;
        h->th_started = false;
        pthread_mutex_unlock(&h->m);
        if (th_runs) {
            uint64_t one = 1;
            ssize_t w;
            do { w = write(h->stop_fd, &one, 8); } while (w < 0 && errno == EINTR);
            HidNsBlocked b;
            pthread_join(h->th, NULL);
        }
    }
    hid_stop_writer(h);
    for (auto *q : { &h->pending, &h->writes })
        for (auto &p : *q) hid_finish_pend(o, p, ST_CANCELLED, 0);
    if (h->stop_fd >= 0) close(h->stop_fd);
    if (o->u.file.fd > 2) { close(o->u.file.fd); o->u.file.fd = -1; }
    free(h->ring);
    pthread_mutex_destroy(&h->m);
    pthread_cond_destroy(&h->c);
    pthread_cond_destroy(&h->wc);
    delete h->ev;
    delete h;
    o->u.file.hid = NULL;
}
int tt_hid_handle_dev(tt_object *o) { return o && o->type == TT_OBJ_FILE && o->u.file.hid ? o->u.file.hid->dev : -1; }

/* queues an overlapped request on q (h->m held); false: its OVERLAPPED is gone or OOM (out_err if set) */
static bool hid_pend_locked(tt_object *o, std::deque<tt_hidh::pend> &q, OVL *ov, uint8_t *buf, tt_hidh::apc_t apc, tt_thread *apc_th, DWORD *out_err = nullptr)
{
    if (!tt::try_deque_push_ok(q)) { if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!tt_poke(&ov->InternalHigh, (ULONG_PTR)0) || !tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        if (out_err) *out_err = 998 /* ERROR_NOACCESS */;
        return false;
    }
    if (apc) tt_thread_pin(apc_th);
    void *hev = nullptr;
    bool busy = !apc && !tt_is_nt_req(ov) &&
                (!tt_peek_ptr(&ov->hEvent, &hev) || !((uintptr_t)hev & ~(uintptr_t)1)) &&
                !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */);
    if (busy) {
        __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
    }
    q.push_back({ ov, buf, tt_issuer(), busy, apc, apc_th });
    return true;
}
static constexpr unsigned HID_SYNC_POOL_CAP = 64;
static tt_hidh::sync *g_hid_sync_pool[HID_SYNC_POOL_CAP];
static int32_t g_hid_sync_pool_n = 0;
static uint32_t g_hid_sync_pool_hint = 0;

static tt_hidh::sync *hid_sync_pool_try_pop()
{
    if (__atomic_load_n(&g_hid_sync_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_hid_sync_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < HID_SYNC_POOL_CAP; i++) {
        unsigned idx = (start + i) & (HID_SYNC_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_hid_sync_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (tt_hidh::sync *s = __atomic_exchange_n(&g_hid_sync_pool[idx], (tt_hidh::sync *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_hid_sync_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_hid_sync_pool_hint, idx, __ATOMIC_RELAXED);
            return s;
        }
    }
    return nullptr;
}

static bool hid_sync_pool_try_push(tt_hidh::sync *s)
{
    if (!s || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_hid_sync_pool_n, __ATOMIC_RELAXED) >= (int32_t)HID_SYNC_POOL_CAP) return false;
    *s = { nullptr, nullptr, 0, false, false, 0, nullptr };
    unsigned start = __atomic_load_n(&g_hid_sync_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < HID_SYNC_POOL_CAP; i++) {
        unsigned idx = (start + i) & (HID_SYNC_POOL_CAP - 1u);
        if (__atomic_load_n(&g_hid_sync_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        tt_hidh::sync *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_hid_sync_pool[idx], &exp, s, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_hid_sync_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_hid_sync_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

static tt_hidh::sync *g_hid_deferred_syncs = nullptr;
static void hid_drain_deferred_syncs();
TT_RETIRE_DRAIN_HOOK(g_hid_sync_drain_hook, hid_drain_deferred_syncs)
static void hid_retire_sync(tt_hidh::sync *s)
{
    tt_hidh::sync *head = __atomic_load_n(&g_hid_deferred_syncs, __ATOMIC_RELAXED);
    do { s->next_drop = head; }
    while (!__atomic_compare_exchange_n(&g_hid_deferred_syncs, &head, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_hid_sync_drain_hook);
}
static void hid_drain_deferred_syncs()
{
    if (__builtin_expect(!__atomic_load_n(&g_hid_deferred_syncs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_hid_sync_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<tt_hidh::sync *>(p);
        if (!rem) return;
        tt_hidh::sync *tail = rem;
        while (tail->next_drop) tail = tail->next_drop;
        tt_hidh::sync *h = __atomic_load_n(&g_hid_deferred_syncs, __ATOMIC_RELAXED);
        do { tail->next_drop = h; }
        while (!__atomic_compare_exchange_n(&g_hid_deferred_syncs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_hid_sync_drain_hook);
    }, /*at_end=*/true);
    tt_hidh::sync *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_hid_deferred_syncs, (tt_hidh::sync *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        tt_hidh::sync *cur = list;
        if (tt_object *drop = cur->obj) {
            cur->obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(drop);
        }
        bool pushed = false;
        {
            tt::NoStop ns;
            list = cur->next_drop;
            cur->next_drop = nullptr;
            repush.held(list);
            pushed = hid_sync_pool_try_push(cur);
        }
        if (!pushed) delete cur;
    }
    repush.end();
}
static void hid_sync_undo(void *p)
{
    auto *s = static_cast<tt_hidh::sync *>(p);
    if (!s) return;
    bool retire = false;
    {
        tt::PlainLock l(s->h->m);
        if (s->linked) {
            for (size_t i = 0; i < s->h->syncs.size(); i++)
                if (s->h->syncs[i] == s) { s->h->syncs[i] = s->h->syncs.back(); s->h->syncs.pop_back(); break; }
            s->linked = false;
            s->refs--;
        }
        retire = (--s->refs == 0);
    }
    if (retire) hid_retire_sync(s);
}
BOOL tt_hid_read_ex(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ovp,
                    void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{
    hid_drain_deferred_syncs();
    tt_hidh *h = o->u.file.hid;
    OVL *ov = (OVL *)ovp;
    if (!h->can_read) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    uint32_t L = h->len[0];
    if (n < L) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
    DWORD zero = 0;
    if (nread && !tt_poke_copy(nread, &zero, sizeof zero)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    NTSTATUS pst = 0;
    if (ov && !tt_is_nt_req(ov) && !tt_probe_write_range(ov, sizeof(OVL), &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (L && !tt_probe_write_range(buf, L, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    uint8_t stack_buf[512];
    std::unique_ptr<uint8_t[]> heap_buf;
    uint8_t *tmp = stack_buf;
    if (L > sizeof stack_buf) {
        heap_buf.reset(new (std::nothrow) uint8_t[L]);
        if (!heap_buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tmp = heap_buf.get();
    }
    if (ov && !apc) tt_overlapped_start(ov);
    tt_test_until_closed(o);
    tt::UnwindUndo sync_undo((void *)nullptr, hid_sync_undo, /*at_end=*/true);
    bool need_drain = false;
    DWORD fail_err = 0;
    bool pending_ret = false;
    bool apc_ret = false;
    {
        tt::SysvScopedLock l(h->m);
        if (tt_io_closed(o)) {   /* nobody would end it any more (bug: it waited for ever) */
            fail_err = 995 /* ERROR_OPERATION_ABORTED */;
        } else if (!h->count && !h->dead && ov && o->u.file.overlapped) {
            DWORD pend_err = 998 /* ERROR_NOACCESS */;
            bool queued = hid_pend_locked(o, h->pending, ov, (uint8_t *)buf, apc, apc_th, &pend_err);
            if (!queued) fail_err = pend_err;
            else if (apc) apc_ret = true;
            else pending_ret = true;
        } else {
            /* synchronous: until a report, an unplug or a cancel (CancelSynchronousIo, CancelIoEx; bug: nothing but input or
             * an unplug ended it, a thread stuck in it held up the program's exit) */
            bool cancelled = false;
            if (!h->count && !h->dead) {
                tt_hidh::sync *me = nullptr;
                if (tt::try_vec_grow(h->syncs, h->syncs.size() + 1)) {
                    tt::NoStop ns;
                    me = hid_sync_pool_try_pop();
                    if (!me) me = new (std::nothrow) tt_hidh::sync{};
                    if (me) {
                        *me = { o, h, tt_issuer(), false, true, 2, nullptr };
                        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                        sync_undo.held(me);
                    }
                }
                if (!me) {
                    fail_err = ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    h->syncs.push_back(me);
                    while (!h->count && !h->dead && !me->cancelled && !tt_process_only_exiter())
                        tt_cond_wait_look(&h->c, &h->m);
                    cancelled = me->cancelled || tt_process_only_exiter();
                    if (me->linked) {
                        for (size_t i = 0; i < h->syncs.size(); i++)
                            if (h->syncs[i] == me) { h->syncs[i] = h->syncs.back(); h->syncs.pop_back(); break; }
                        me->linked = false;
                        me->refs--;
                    }
                    {
                        tt::NoStop ns;
                        sync_undo.end();
                        if (--me->refs == 0) {
                            hid_retire_sync(me);
                            need_drain = true;
                        }
                    }
                }
            }
            if (!fail_err) {
                if (cancelled) fail_err = 995 /* ERROR_OPERATION_ABORTED */;
                else if (!h->count) fail_err = 1167 /* ERROR_DEVICE_NOT_CONNECTED */;
                else {
                    memcpy(tmp, h->ring + h->head * L, L);
                    h->head = (h->head + 1) % h->nbuf;
                    h->count--;
                }
            }
        }
    }
    if (need_drain) hid_drain_deferred_syncs();
    if (apc_ret) return TRUE;
    if (pending_ret) { tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    if (fail_err) { tt_set_last_error(fail_err); return FALSE; }
    if (L && !tt_poke_copy(buf, tmp, L)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (nread && !tt_poke_copy(nread, &L, sizeof L)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (apc) tt_complete_io_apc(apc_th, apc, ov, 0, L);
    else if (ov) tt_overlapped_complete(o, ov, 0, L, true);
    return TRUE;
}
BOOL tt_hid_read(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ovp)
{
    return tt_hid_read_ex(o, buf, n, nread, ovp, nullptr, nullptr);
}

/* the pending reads and writes that match (all, the one with ov, or those `only` issued) end with STATUS_CANCELLED; with syncs
 * also the synchronous reads that match (CancelIoEx(h, NULL)). Without, it is the last CloseHandle: writes are sent first. A
 * write that is being sent ends for the program; the transfer itself cannot be stopped, and only uses the writer's copy */
bool tt_hid_cancel(tt_object *o, void *ov, tt_thread *only, bool syncs)
{
    tt_hidh *h = o->u.file.hid;
    bool any = false, any_async = false, began = false;
    if (!syncs) hid_stop_writer(h);
    pthread_mutex_lock(&h->m);
    if (syncs && !ov)
        for (tt_hidh::sync *s : h->syncs) if (!s->cancelled && (!only || s->issuer == only->serial)) { s->cancelled = true; any = true; }
    if (any) pthread_cond_broadcast(&h->c);
    for (;;) {
        tt_hidh::pend batch[16];
        size_t n = 0;
        for (auto *q : { &h->pending, &h->writes }) {
            size_t qw = 0;
            for (size_t i = 0; i < q->size(); i++) {
                if (n < 16 && (!ov || (*q)[i].ov == ov) && (!only || (*q)[i].issuer == only->serial)) {
                    batch[n++] = std::move((*q)[i]);
                } else {
                    if (qw != i) (*q)[qw] = std::move((*q)[i]);
                    qw++;
                }
            }
            q->erase(q->begin() + (ptrdiff_t)qw, q->end());
        }
        if (n == 0) break;
        any_async = true;
        if (!began) { h->completing.begin(); began = true; }
        pthread_mutex_unlock(&h->m);
        for (size_t i = 0; i < n; i++) hid_finish_pend(o, batch[i], ST_CANCELLED, 0);
        pthread_mutex_lock(&h->m);
    }
    if (began) h->completing.end_locked(&h->c);
    h->completing.wait(&h->c, &h->m);
    pthread_mutex_unlock(&h->m);
    return any || any_async;
}

/* CancelSynchronousIo: the synchronous read the thread (its serial) is in */
bool tt_hid_cancel_sync(uint64_t thread)
{
    if (!thread || !__atomic_load_n(&hid_list.open, __ATOMIC_RELAXED)) return false;
    bool any = false;
    tt::SysvScopedLock l(hid_list.lock);
    for (tt_hidh *h : hid_list.handles) {
        pthread_mutex_lock(&h->m);
        bool hit = false;
        for (tt_hidh::sync *s : h->syncs) if (s->issuer == thread && !s->cancelled) { s->cancelled = true; hit = true; }
        if (hit) { pthread_cond_broadcast(&h->c); any = true; }
        pthread_mutex_unlock(&h->m);
    }
    return any;
}

/* a thread ended (or was terminated): its pending reads and writes end with STATUS_CANCELLED unless their handle is bound to a
 * completion port (as xusb.cpp); a terminated thread's synchronous read is unlisted (it never comes back to it) */
void tt_hid_thread_gone(uint64_t thread)
{
    if (!thread || !__atomic_load_n(&hid_list.open, __ATOMIC_RELAXED)) return;
    /* collected under the locks in zero-alloc stack batches, completed after them with a reference on the handle
     * (it cannot be released meanwhile): completion (event, port, waiters) may come back into hid_list.lock (bug:
     * completed under it, a self-deadlock); a handle already being destroyed completes its own in tt_hid_release */
    for (;;) {
        std::pair<tt_object *, tt_hidh::pend> batch[16];
        size_t n = 0;
        bool more = false;
        {
            tt::SysvScopedLock l(hid_list.lock);
            for (tt_hidh *h : hid_list.handles) {
                pthread_mutex_lock(&h->m);
                size_t sw = 0;
                for (size_t i = 0; i < h->syncs.size(); i++) {
                    tt_hidh::sync *s = h->syncs[i];
                    if (s->issuer == thread) {
                        s->cancelled = true;
                        s->linked = false;
                        if (--s->refs == 0) hid_retire_sync(s);
                    } else {
                        h->syncs[sw++] = s;
                    }
                }
                h->syncs.erase(h->syncs.begin() + (ptrdiff_t)sw, h->syncs.end());
                if (!h->obj->port) {
                    for (auto *q : { &h->pending, &h->writes }) {
                        size_t qw = 0;
                        for (size_t i = 0; i < q->size(); i++) {
                            if ((*q)[i].issuer == thread) {
                                if (n < 16 && tt_object_try_ref(h->obj)) {
                                    batch[n++] = { h->obj, std::move((*q)[i]) };
                                    h->completing.begin();
                                    continue;
                                }
                                if (n >= 16) more = true;
                            }
                            if (qw != i) (*q)[qw] = std::move((*q)[i]);
                            qw++;
                        }
                        q->erase(q->begin() + (ptrdiff_t)qw, q->end());
                    }
                }
                pthread_mutex_unlock(&h->m);
            }
        }
        for (size_t i = 0; i < n; i++) {
            hid_finish_pend(batch[i].first, batch[i].second, ST_CANCELLED, 0);
            tt_hidh *h = batch[i].first->u.file.hid;
            h->completing.end_unlocked(&h->c, &h->m);
            tt_object_release(batch[i].first);
        }
        if (!more) break;
    }
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[16];
        tt_object *drain[16];
        size_t dn = 0;
        {
            tt::SysvScopedLock l(hid_list.lock);
            for (tt_hidh *h : hid_list.handles) {
                if (h->obj->port || !__atomic_load_n(&h->completing.under_way, __ATOMIC_ACQUIRE)) continue;
                uintptr_t k = (uintptr_t)h->obj;
                if (k <= after) continue;
                if (dn == 16 && k >= keys[15]) continue;
                size_t pos = dn < 16 ? dn++ : 15;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    drain[pos] = drain[pos - 1];
                    pos--;
                }
                keys[pos] = k;
                drain[pos] = h->obj;
            }
            for (size_t i = 0; i < dn; i++)
                if (!tt_object_try_ref(drain[i])) drain[i] = nullptr;
        }
        if (!dn) break;
        after = keys[dn - 1];
        for (size_t i = 0; i < dn; i++) {
            if (!drain[i]) continue;
            hid_drain_in_flight(drain[i]->u.file.hid);
            tt_object_release(drain[i]);
        }
    }
    hid_drain_deferred_syncs();
}

/* a report transfer through hidraw: write() for output reports, HIDIOC* for the rest */
/* an overlapped write to a USB device goes to the writer thread. "WriteFile may return before the write operation is complete. In this
 * scenario, WriteFile returns FALSE and the GetLastError function returns ERROR_IO_PENDING" (learn.microsoft.com, WriteFile).
 * WR_NOW: the caller sends it */
enum hid_wr { WR_NOW, WR_SENT, WR_QUEUED, WR_FAILED };
static hid_wr hid_write_queue(tt_object *o, OVL *ov, const uint8_t *b, uint32_t wlen, tt_hidh::apc_t apc, tt_thread *apc_th)
{
    tt_hidh *h = o->u.file.hid;
    tt_hidh::HidBuf data;                      /* b is already staged in host memory */
    if (!data.alloc(wlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return WR_FAILED; }
    memcpy(data.data(), b, wlen);
    tt::SysvScopedLock l(h->m);
    if (tt_io_closed(o) || h->wstop) { tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return WR_FAILED; }
    if (h->dead) return WR_NOW;                /* unplugged: fails at once */
    if (h->sock && h->writes.empty()) {
        if (send(h->fd, data.data(), wlen, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0) return WR_SENT;
        if (errno != EAGAIN) return WR_NOW;
    }
    if (!h->wth_started) {
        pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
        h->wth_started = pthread_create(&h->wth, &a, writer, h) == 0;
        pthread_attr_destroy(&a);
        if (!h->wth_started) return WR_NOW;    /* slower, but sent */
    }
    DWORD pend_err = 998 /* ERROR_NOACCESS */;
    if (!hid_pend_locked(o, h->writes, ov, nullptr, apc, apc_th, &pend_err)) { tt_set_last_error(pend_err); return WR_FAILED; }
    h->writes.back().seq = ++h->wseq;
    h->writes.back().data = std::move(data);
    pthread_cond_signal(&h->wc);
    return WR_QUEUED;
}
BOOL tt_hid_write_ex(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov,
                     void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{
    tt_hidh *h = o->u.file.hid;
    DWORD zero = 0;
    if (written && !tt_poke_copy(written, &zero, sizeof zero)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    if (h->fd < 0 && !h->ev_write) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!n) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
    NTSTATUS pst = 0;   /* the I/O manager probes the buffer: an error, not a fault in here (as tt_hid_read) */
    if ((ov && !tt_is_nt_req(ov) && !tt_probe_write_range(ov, sizeof(OVL), &pst)) || !tt_probe_read_range(buf, n, &pst)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    uint8_t rid = 0;
    if (!tt_peek_copy(&rid, buf, 1)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    uint32_t L = h->len[1];
    if (!has_id(h->ids[1], rid) || n < L || !L) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->fd < 0) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return FALSE; }
    uint32_t wlen = h->rlen[1][rid];
    if (!wlen || wlen > L) wlen = L;
    uint8_t sbuf[256];
    std::unique_ptr<uint8_t[]> hbuf;
    uint8_t *tmp = sbuf;
    if (wlen > sizeof sbuf) {
        hbuf.reset(new (std::nothrow) uint8_t[wlen]);
        if (!hbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tmp = hbuf.get();
    }
    tmp[0] = rid;
    if (wlen > 1 && !tt_peek_copy(tmp + 1, (const uint8_t *)buf + 1, wlen - 1)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    if (ov && !apc) tt_overlapped_start(ov);
    ssize_t r = 0;
    hid_wr how = ov && o->u.file.overlapped && h->usb ? hid_write_queue(o, (OVL *)ov, tmp, wlen, apc, apc_th) : WR_NOW;
    if (how == WR_FAILED) return FALSE;
    if (how == WR_QUEUED) {
        if (apc) return TRUE;
        tt_set_last_error(997 /* ERROR_IO_PENDING */);
        return FALSE;
    }
    if (how == WR_NOW) do r = write(h->fd, tmp, wlen); while (r < 0 && errno == EINTR);
    if (r < 0) {
        int er = errno;
        DWORD e = xfer_errno(er);
        if (__builtin_expect(tt_debug, 0)) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned hid_wr2_n[64];
            if (tt_trace_budget(&hid_wr2_n[(unsigned)er % 64u], "hid write failures"))
                TT_TRACE("hid: write: %s\n", strerror(er));
        }
        tt_set_last_error(e);
        return FALSE;
    }
    if (written && !tt_poke_copy(written, &L, sizeof L)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    if (apc) tt_complete_io_apc(apc_th, apc, ov, 0, L);
    else if (ov) tt_overlapped_complete(o, ov, 0, L, true);
    return TRUE;
}
BOOL tt_hid_write(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov)
{
    return tt_hid_write_ex(o, buf, n, written, ov, nullptr, nullptr);
}

/* ---- IOCTL_HID_* ---- */
#define HID_CODE(id, method) ((0x0b << 16) | ((id) << 2) | (method))
enum : DWORD {
    IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS = HID_CODE(104, 0), IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS = HID_CODE(105, 0),
    IOCTL_HID_GET_COLLECTION_INFORMATION = HID_CODE(106, 0), IOCTL_HID_GET_POLL_FREQUENCY_MSEC = HID_CODE(102, 0),
    IOCTL_HID_SET_POLL_FREQUENCY_MSEC = HID_CODE(103, 0),
    IOCTL_HID_GET_COLLECTION_DESCRIPTOR = HID_CODE(100, 3), IOCTL_HID_FLUSH_QUEUE = HID_CODE(101, 3),
    IOCTL_HID_SET_FEATURE = HID_CODE(100, 1), IOCTL_HID_SET_OUTPUT_REPORT = HID_CODE(101, 1),
    IOCTL_HID_GET_FEATURE = HID_CODE(100, 2), IOCTL_GET_PHYSICAL_DESCRIPTOR = HID_CODE(102, 2),
    IOCTL_HID_GET_HARDWARE_ID = HID_CODE(103, 2), IOCTL_HID_GET_INPUT_REPORT = HID_CODE(104, 2),
    IOCTL_HID_GET_MANUFACTURER_STRING = HID_CODE(110, 2), IOCTL_HID_GET_PRODUCT_STRING = HID_CODE(111, 2),
    IOCTL_HID_GET_SERIALNUMBER_STRING = HID_CODE(112, 2), IOCTL_HID_GET_INDEXED_STRING = HID_CODE(120, 2),
    IOCTL_HID_GET_DRIVER_CONFIG = HID_CODE(100, 0), IOCTL_HID_SET_DRIVER_CONFIG = HID_CODE(101, 0),
    IOCTL_HID_GET_MS_GENRE_DESCRIPTOR = HID_CODE(121, 2),
};
struct HID_DRIVER_CONFIG { ULONG Size, RingBufferSize; };

static BOOL put_string(const char *s, void *out, DWORD out_len, DWORD *ret)
{
    if (!s || !*s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!out || out_len < 2) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, out_len, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    WCHAR w[256];
    int n = tt_utf8_to_utf16(s, -1, w, 255);   /* includes the NUL */
    if (n <= 0) n = 1;
    w[n - 1] = 0;
    DWORD bytes = std::min<DWORD>(out_len & ~1u, (DWORD)n * 2);
    w[bytes / 2 - 1] = 0;
    if (!tt_poke_copy(out, w, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (ret) *ret = bytes;
    return TRUE;
}

static bool hid_usb_dev_dir(const tt_hid_dev *d, char *out, size_t cap)
{
    if (!d || !d->syspath[0] || !out || !cap) return false;
    snprintf(out, cap, "%s", d->syspath);
    for (int i = 0; i < 4; i++) {
        char *sl = strrchr(out, '/');
        if (!sl || sl == out) break;
        *sl = '\0';
        char probe[PATH_MAX];
        snprintf(probe, sizeof probe, "%s/idVendor", out);
        if (exists(probe)) return true;
    }
    out[0] = '\0';
    return false;
}

static bool hid_read_sysfs_bytes(const char *path, std::vector<uint8_t> *out)
{
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    out->clear();
    uint8_t chunk[1024];
    for (;;) {
        ssize_t r;
        do { r = read(fd, chunk, sizeof chunk); } while (r < 0 && errno == EINTR);
        if (r < 0) { close(fd); out->clear(); return false; }
        if (r == 0) break;
        size_t need = 0;
        if (__builtin_add_overflow(out->size(), (size_t)r, &need) || !tt::try_vec_grow(*out, need)) {
            close(fd);
            out->clear();
            return false;
        }
        out->insert(out->end(), chunk, chunk + r);
    }
    close(fd);
    return true;
}

static BOOL hid_put_sysfs_string(const tt_hid_dev *d, const char *cached, const char *sysfs_name, void *out, DWORD out_len, DWORD *ret)
{
    if (cached && *cached) return put_string(cached, out, out_len, ret);
    char usb[PATH_MAX];
    if (hid_usb_dev_dir(d, usb, sizeof usb)) {
        char path[PATH_MAX], buf[256] = "";
        snprintf(path, sizeof path, "%s/%s", usb, sysfs_name);
        if (read_text(path, buf, sizeof buf) && buf[0])
            return put_string(buf, out, out_len, ret);
    }
    return put_string(cached, out, out_len, ret);
}

static WINAPI BOOL hid_ioctl(tt_hidh *h, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, bool probe_in = true)
{
    *ret = 0;
    /* the I/O manager probes the buffers before hidclass sees the request: a bad one is ERROR_NOACCESS (bug: a fault
     * inside Titania); a missing one gets each request's own error below */
    NTSTATUS pst = 0;
    if ((probe_in && in && in_len && !tt_probe_read_range(in, in_len, &pst)) || (out && out_len && !tt_probe_write_range(out, out_len, &pst))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    tt_hid_coll *c = nullptr;
    tt_hid_dev *d = hid_dev_of(h, &c);
    if (!d || !c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    switch (code) {
    case IOCTL_HID_GET_COLLECTION_INFORMATION: {
        struct { ULONG DescriptorSize; BOOLEAN Polled; UCHAR Reserved1; USHORT VendorID, ProductID, VersionNumber; } info = {};
        if (!out || out_len < sizeof info) { tt_set_last_error(234 /* ERROR_MORE_DATA: STATUS_BUFFER_OVERFLOW */); return FALSE; }
        info.DescriptorSize = c->pp_len; info.VendorID = d->vid; info.ProductID = d->pid; info.VersionNumber = d->ver;
        if (!tt_poke_copy(out, &info, sizeof info)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = sizeof info;
        return TRUE;
    }
    case IOCTL_HID_GET_COLLECTION_DESCRIPTOR:
        if (!out || out_len < c->pp_len) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
        if (c->pp_len && !tt_poke_copy(out, c->pp, c->pp_len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = c->pp_len;
        return TRUE;
    case IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS: {
        if (!out || out_len < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        ULONG nbuf;
        pthread_mutex_lock(&h->m); nbuf = h->nbuf; pthread_mutex_unlock(&h->m);
        if (!tt_poke_copy(out, &nbuf, 4)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = 4;
        return TRUE;
    }
    case IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS: {
        if (!in || in_len != 4) { tt_set_last_error(234 /* ERROR_MORE_DATA: STATUS_BUFFER_OVERFLOW */); return FALSE; }
        ULONG n = 0;
        if (probe_in ? !tt_peek_copy(&n, in, 4) : (memcpy(&n, in, 4), false)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        if (n < 2 || n > 512) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        uint32_t L = h->len[0] ? h->len[0] : 1;
        uint8_t *ring = (uint8_t *)calloc(n, L);
        if (!ring) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        pthread_mutex_lock(&h->m);
        uint32_t keep = std::min<uint32_t>(h->count, n), skip = h->count - keep;
        for (uint32_t i = 0; i < keep; i++) memcpy(ring + i * L, h->ring + ((h->head + skip + i) % h->nbuf) * L, L);
        free(h->ring);
        h->ring = ring; h->nbuf = n; h->head = 0; h->count = keep;
        pthread_mutex_unlock(&h->m);
        return TRUE;
    }
    case IOCTL_HID_GET_DRIVER_CONFIG: {   /* the handle's input report queue, as HidD_GetNumInputBuffers */
        if (!out || out_len < sizeof(HID_DRIVER_CONFIG)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        HID_DRIVER_CONFIG cfg = { sizeof cfg, 0 };
        pthread_mutex_lock(&h->m); cfg.RingBufferSize = h->nbuf; pthread_mutex_unlock(&h->m);
        if (!tt_poke_copy(out, &cfg, sizeof cfg)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = sizeof cfg;
        return TRUE;
    }
    case IOCTL_HID_SET_DRIVER_CONFIG: {
        HID_DRIVER_CONFIG cfg;
        if (!in || in_len < sizeof cfg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (probe_in ? !tt_peek_copy(&cfg, in, sizeof cfg) : (memcpy(&cfg, in, sizeof cfg), false)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        return hid_ioctl(h, IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS, &cfg.RingBufferSize, 4, NULL, 0, ret, false);
    }
    case IOCTL_HID_FLUSH_QUEUE:
        pthread_mutex_lock(&h->m); h->count = 0; h->head = 0; pthread_mutex_unlock(&h->m);
        return TRUE;
    case IOCTL_HID_GET_POLL_FREQUENCY_MSEC: {
        if (!out || out_len < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        ULONG z = 0;
        pthread_mutex_lock(&h->m); z = h->poll_freq_msec; pthread_mutex_unlock(&h->m);
        if (!tt_poke_copy(out, &z, 4)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = 4;
        return TRUE;
    }
    case IOCTL_HID_SET_POLL_FREQUENCY_MSEC: {
        if (!in || in_len < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ULONG v = 0;
        if (probe_in ? !tt_peek_copy(&v, in, 4) : (memcpy(&v, in, 4), false)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        if (v > 10000u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        pthread_mutex_lock(&h->m); h->poll_freq_msec = v; pthread_mutex_unlock(&h->m);
        return TRUE;
    }
    case IOCTL_HID_GET_HARDWARE_ID: {
        if (!out) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
        WCHAR multi[512];
        size_t mlen = 0;
        auto push_id = [&](const char *s) {
            for (const char *p = s; *p && mlen + 2 < 512; p++) multi[mlen++] = (WCHAR)(unsigned char)*p;
            if (mlen + 1 < 512) multi[mlen++] = 0;
        };
        char line[96];
        if (d->iface >= 0) {
            if (d->ncoll > 1) {
                snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X&REV_%04X&MI_%02X&Col%02X",
                         d->vid, d->pid, d->ver, d->iface & 0xFF, (h->coll + 1) & 0xFF);
                push_id(line);
                snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X&MI_%02X&Col%02X",
                         d->vid, d->pid, d->iface & 0xFF, (h->coll + 1) & 0xFF);
                push_id(line);
            } else {
                snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X&REV_%04X&MI_%02X",
                         d->vid, d->pid, d->ver, d->iface & 0xFF);
                push_id(line);
                snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X&MI_%02X",
                         d->vid, d->pid, d->iface & 0xFF);
                push_id(line);
            }
        }
        snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X&REV_%04X", d->vid, d->pid, d->ver);
        push_id(line);
        snprintf(line, sizeof line, "HID\\VID_%04X&PID_%04X", d->vid, d->pid);
        push_id(line);
        multi[mlen++] = 0;
        DWORD need = (DWORD)(mlen * sizeof(WCHAR));
        if (out_len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_poke_copy(out, multi, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *ret = need;
        return TRUE;
    }
    case IOCTL_HID_GET_MANUFACTURER_STRING:
        return hid_put_sysfs_string(d, d->manufacturer, "manufacturer", out, out_len, ret);
    case IOCTL_HID_GET_PRODUCT_STRING:
        return hid_put_sysfs_string(d, d->product, "product", out, out_len, ret);
    case IOCTL_HID_GET_SERIALNUMBER_STRING:
        return hid_put_sysfs_string(d, d->serial, "serial", out, out_len, ret);
    case IOCTL_HID_GET_FEATURE: case IOCTL_HID_SET_FEATURE: case IOCTL_HID_GET_INPUT_REPORT: case IOCTL_HID_SET_OUTPUT_REPORT: {
        bool get = code == IOCTL_HID_GET_FEATURE || code == IOCTL_HID_GET_INPUT_REPORT;
        int type = code == IOCTL_HID_GET_INPUT_REPORT ? 0 : code == IOCTL_HID_SET_OUTPUT_REPORT ? 1 : 2;
        uint8_t *b = (uint8_t *)(get ? out : in);
        DWORD n = get ? out_len : in_len;
        if (!b || !n) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
        uint8_t rid = 0;
        if (!tt_peek_copy(&rid, b, 1)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        uint32_t L = h->len[type];
        if (!L || L > 0x3FFFu || !has_id(h->ids[type], rid) || n < L) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        uint32_t wlen = h->rlen[type][rid];
        if (!wlen || wlen > L) wlen = L;
        NTSTATUS pst = 0;
        if (get ? !tt_probe_write_range(b, L, &pst) : !tt_probe_read_range(b, L, &pst)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        if (h->fd < 0) { tt_set_last_error(h->ev || h->ev_write ? 1 /* ERROR_INVALID_FUNCTION */ : ERROR_ACCESS_DENIED); return FALSE; }
        uint8_t sbuf[256];
        std::unique_ptr<uint8_t[]> hbuf;
        uint8_t *tmp = sbuf;
        if (L > sizeof sbuf) {
            hbuf.reset(new (std::nothrow) uint8_t[L]);
            if (!hbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            tmp = hbuf.get();
        }
        tmp[0] = rid;
        if (get) {
            if (L > 1) memset(tmp + 1, 0, L - 1);
        } else if (wlen > 1 && !tt_peek_copy(tmp + 1, b + 1, wlen - 1)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        unsigned long req = code == IOCTL_HID_GET_FEATURE ? HIDIOCGFEATURE(wlen) : code == IOCTL_HID_SET_FEATURE ? HIDIOCSFEATURE(wlen)
                          : code == IOCTL_HID_GET_INPUT_REPORT ? HIDIOCGINPUT(wlen) : HIDIOCSOUTPUT(wlen);
        int r;
        do { r = ioctl(h->fd, req, tmp); } while (r < 0 && errno == EINTR);
        if (r < 0 && errno == ENOTTY && code == IOCTL_HID_SET_OUTPUT_REPORT) {
            ssize_t w;
            do { w = write(h->fd, tmp, wlen); } while (w < 0 && errno == EINTR);
            r = (int)w;   /* kernels before 5.11 */
        }
        if (r < 0) {
            int er = errno;
            DWORD e = er == ENOTTY || er == EINVAL ? 1 /* ERROR_INVALID_FUNCTION */ : xfer_errno(er);
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned hid_ioctl_n[64];
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&hid_ioctl_n[(unsigned)er % 64u], "hid ioctl failures"))
                    TT_TRACE("hid: ioctl %#x: %s\n", code, strerror(er));
            }
            tt_set_last_error(e);
            return FALSE;
        }
        if (get) {
            if (!h->numbered) tmp[0] = 0;
            if (!tt_poke_copy(b, tmp, L)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
        *ret = get ? L : 0;
        return TRUE;
    }
    case IOCTL_HID_GET_INDEXED_STRING: {
        if (!in || in_len < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!out || out_len < 2) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
        ULONG idx = 0;
        if (probe_in ? !tt_peek_copy(&idx, in, 4) : (memcpy(&idx, in, 4), false)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        char usb[PATH_MAX];
        if (hid_usb_dev_dir(d, usb, sizeof usb)) {
            char path[PATH_MAX], direct[256] = "";
            snprintf(path, sizeof path, "%s/string_%lu", usb, (unsigned long)idx);
            if (read_text(path, direct, sizeof direct) && direct[0])
                return put_string(direct, out, out_len, ret);
            std::vector<uint8_t> desc;
            snprintf(path, sizeof path, "%s/descriptors", usb);
            if (hid_read_sysfs_bytes(path, &desc) && desc.size() >= 18 && desc[0] >= 18 && desc[1] == 1) {
                if (idx != 0 && idx == desc[14]) return hid_put_sysfs_string(d, d->manufacturer, "manufacturer", out, out_len, ret);
                if (idx != 0 && idx == desc[15]) return hid_put_sysfs_string(d, d->product, "product", out, out_len, ret);
                if (idx != 0 && idx == desc[16]) return hid_put_sysfs_string(d, d->serial, "serial", out, out_len, ret);
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        }
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    case IOCTL_GET_PHYSICAL_DESCRIPTOR:
    case IOCTL_HID_GET_MS_GENRE_DESCRIPTOR: {
        const char *fname = (code == IOCTL_GET_PHYSICAL_DESCRIPTOR) ? "physical_descriptor" : "ms_genre_descriptor";
        std::vector<uint8_t> bytes;
        char path[PATH_MAX];
        bool found = false;
        if (d->syspath[0]) {
            snprintf(path, sizeof path, "%s/%s", d->syspath, fname);
            found = hid_read_sysfs_bytes(path, &bytes);
        }
        if (!found) {
            char usb[PATH_MAX];
            if (hid_usb_dev_dir(d, usb, sizeof usb)) {
                snprintf(path, sizeof path, "%s/%s", usb, fname);
                found = hid_read_sysfs_bytes(path, &bytes);
            }
        }
        if (!found) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        if (!out) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
        if (bytes.size() > out_len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!bytes.empty() && !tt_poke_copy(out, bytes.data(), bytes.size())) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        *ret = (DWORD)bytes.size();
        return TRUE;
    }
    }
    tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
    return FALSE;
}

BOOL tt_hid_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, void *ov)
{
    DWORD n = 0;
    NTSTATUS pst = 0;
    if ((ret && !tt_mem_writable(ret, sizeof *ret)) ||
        (ov && !tt_is_nt_req(ov) && !tt_probe_write_range(ov, sizeof(OVL), &pst))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    BOOL ok = hid_ioctl(o->u.file.hid, code, in, in_len, out, out_len, &n);
    bool more = !ok && tt_get_last_error() == 234 /* ERROR_MORE_DATA */;
    if ((ok || more) && ret && !tt_poke_copy(ret, &n, sizeof n)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    if (ov) {
        if (ok) tt_overlapped_complete(o, ov, 0, n, true);
        else if (more) {
            tt_overlapped_complete(o, ov, 0x80000005u /* STATUS_BUFFER_OVERFLOW */, n, false);
            tt_set_last_error(234 /* ERROR_MORE_DATA */);
        }
    }
    return ok;
}

/* ================================================================== HidD_* */

/* the HID state of a handle; sets the error a non-HID handle gets */
static WINAPI TT_NOSP tt_object *hid_handle_raw(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (!o->u.file.hid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }   /* a HID IOCTL on a plain file, as Windows */
    return o.release();
}
static inline __attribute__((always_inline)) tt::Ref hid_handle(HANDLE h)
{
    return tt::Ref(hid_handle_raw(h));
}
static WINAPI TT_NOSP __attribute__((noinline)) BOOL hidd_ioctl(HANDLE file, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, bool probe_in = true)
{
    tt::Ref o = hid_handle(file);
    if (!o) return FALSE;
    DWORD r;
    return hid_ioctl(o->u.file.hid, code, in, in_len, out, out_len, &r, probe_in);
}

static WINAPI void tt_HidD_GetHidGuid(GUID *g)
{
    static const GUID hid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    if (g) tt_poke_copy(g, &hid, sizeof hid);
}
struct HIDD_ATTRIBUTES { ULONG Size; USHORT VendorID, ProductID, VersionNumber; };
static WINAPI TT_NOSP BOOLEAN tt_HidD_GetAttributes(HANDLE file, HIDD_ATTRIBUTES *a)
{
    tt::Ref o = hid_handle(file);
    if (!o) return FALSE;
    if (!a || !tt_mem_writable(a, sizeof *a)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_hid_dev *d = nullptr;
    if (o->u.file.hid->dev < 0) {
        d = virtual_hid_dev(o->u.file.hid->coll);
    } else {
        tt::ScopedLock l(devs_lock);
        int idx = o->u.file.hid->dev;
        if (idx >= 0 && (size_t)idx < devs.size()) d = devs.data()[idx];
    }
    if (!d) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    HIDD_ATTRIBUTES out = { sizeof out, d->vid, d->pid, d->ver };
    if (!tt_poke_copy(a, &out, sizeof out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static pthread_mutex_t g_hid_pp_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_hid_pp_bufs;
static WINAPI BOOLEAN tt_HidD_GetPreparsedData(HANDLE file, void **pd)
{
    tt::Ref o = hid_handle(file);
    if (!o) return FALSE;
    if (!pd || !tt_mem_writable(pd, sizeof *pd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_hid_coll *c = nullptr;
    if (!hid_dev_of(o->u.file.hid, &c) || !c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    void *p = tt_heap_alloc(c->pp_len, false);
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(p, c->pp, c->pp_len);
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_hid_pp_lock);
        if (tt::try_hash_insert_probe(g_hid_pp_bufs)) {
            g_hid_pp_bufs.insert(p);
            tracked = true;
        }
    }
    if (!tracked) {
        tt_heap_free(p);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_poke_copy(pd, &p, sizeof p)) {
        bool owned = false;
        { tt::SysvScopedLock l(g_hid_pp_lock); owned = g_hid_pp_bufs.erase(p) != 0; }
        if (owned) tt_heap_free(p);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOLEAN tt_HidD_FreePreparsedData(void *pd)
{
    if (!pd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    {
        tt::ScopedLock l(g_hid_pp_lock);
        if (!g_hid_pp_bufs.erase(pd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    memset(pd, 0, 8);
    tt_heap_free(pd);
    return TRUE;
}
static WINAPI BOOLEAN tt_HidD_GetFeature(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_FEATURE, NULL, 0, b, n); }
static WINAPI BOOLEAN tt_HidD_SetFeature(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_SET_FEATURE, b, n, NULL, 0); }
static WINAPI BOOLEAN tt_HidD_GetInputReport(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_INPUT_REPORT, NULL, 0, b, n); }
static WINAPI BOOLEAN tt_HidD_SetOutputReport(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_SET_OUTPUT_REPORT, b, n, NULL, 0); }
static WINAPI BOOLEAN tt_HidD_GetManufacturerString(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_MANUFACTURER_STRING, NULL, 0, b, n); }
static WINAPI BOOLEAN tt_HidD_GetProductString(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_PRODUCT_STRING, NULL, 0, b, n); }
static WINAPI BOOLEAN tt_HidD_GetSerialNumberString(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_SERIALNUMBER_STRING, NULL, 0, b, n); }
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_HidD_GetIndexedString(HANDLE f, ULONG i, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_INDEXED_STRING, &i, 4, b, n, false); }
static WINAPI BOOLEAN tt_HidD_GetPhysicalDescriptor(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_GET_PHYSICAL_DESCRIPTOR, NULL, 0, b, n); }
static WINAPI BOOLEAN tt_HidD_GetNumInputBuffers(HANDLE f, ULONG *n) { return hidd_ioctl(f, IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS, NULL, 0, n, 4); }
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_HidD_SetNumInputBuffers(HANDLE f, ULONG n) { return hidd_ioctl(f, IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS, &n, 4, NULL, 0, false); }
static WINAPI BOOLEAN tt_HidD_FlushQueue(HANDLE f) { return hidd_ioctl(f, IOCTL_HID_FLUSH_QUEUE, NULL, 0, NULL, 0); }
static WINAPI BOOLEAN tt_HidD_GetMsGenreDescriptor(HANDLE f, void *b, ULONG n) { return hidd_ioctl(f, IOCTL_HID_GET_MS_GENRE_DESCRIPTOR, NULL, 0, b, n); }
/* HIDD_CONFIGURATION is { cookie, HID_DRIVER_CONFIG }: hidclass sees the part after the cookie */
struct HIDD_CONFIGURATION { void *cookie; HID_DRIVER_CONFIG cfg; };
static WINAPI BOOLEAN tt_HidD_GetConfiguration(HANDLE f, HIDD_CONFIGURATION *c, ULONG n)
{
    if (!c || n != sizeof *c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(c, sizeof *c, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!hidd_ioctl(f, IOCTL_HID_GET_DRIVER_CONFIG, NULL, 0, &c->cfg, sizeof c->cfg)) return FALSE;
    void *cookie = (void *)&tt_HidD_GetConfiguration;   /* hid.dll's mark: Set takes only what Get filled */
    if (!tt_poke_copy(&c->cookie, &cookie, sizeof cookie)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOLEAN tt_HidD_SetConfiguration(HANDLE f, HIDD_CONFIGURATION *c, ULONG n)
{
    if (!c || n != sizeof *c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HIDD_CONFIGURATION snap;
    if (!tt_peek_copy(&snap, c, sizeof snap)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (snap.cookie != (void *)&tt_HidD_GetConfiguration || snap.cfg.Size != sizeof snap.cfg) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    return hidd_ioctl(f, IOCTL_HID_SET_DRIVER_CONFIG, &snap.cfg, sizeof snap.cfg, NULL, 0, false);
}
/* hid.dll's self-test: copies "Hello\n" (truncated, always terminated) and returns its size */
static WINAPI TT_NOSP ULONG tt_HidD_Hello(char *b, ULONG n)
{
    static const char hello[] = "Hello\n";
    if (b && n) {
        ULONG k = std::min<ULONG>(n, (ULONG)sizeof hello);
        char tmp[sizeof hello];
        memcpy(tmp, hello, k);
        tmp[k - 1] = 0;
        tt_poke_copy(b, tmp, k);
    }
    return sizeof hello;
}

TT_EXPORTS("hid", hid,
    TT_X(HidD_GetHidGuid), TT_X(HidD_GetAttributes), TT_X(HidD_GetPreparsedData), TT_X(HidD_FreePreparsedData),
    TT_X(HidD_GetFeature), TT_X(HidD_SetFeature), TT_X(HidD_GetInputReport), TT_X(HidD_SetOutputReport),
    TT_X(HidD_GetManufacturerString), TT_X(HidD_GetProductString), TT_X(HidD_GetSerialNumberString),
    TT_X(HidD_GetIndexedString), TT_X(HidD_GetPhysicalDescriptor), TT_X(HidD_GetNumInputBuffers),
    TT_X(HidD_SetNumInputBuffers), TT_X(HidD_FlushQueue),
    TT_X(HidP_GetCaps), TT_X(HidP_GetButtonCaps), TT_X(HidP_GetSpecificButtonCaps), TT_X(HidP_GetValueCaps),
    TT_X(HidP_GetSpecificValueCaps), TT_X(HidP_GetLinkCollectionNodes), TT_X(HidP_GetUsageValue),
    TT_X(HidP_GetScaledUsageValue), TT_X(HidP_GetUsageValueArray), TT_X(HidP_SetUsageValue),
    TT_X(HidP_SetScaledUsageValue), TT_X(HidP_SetUsageValueArray), TT_X(HidP_GetUsages), TT_X(HidP_GetUsagesEx),
    TT_X(HidP_SetUsages), TT_X(HidP_UnsetUsages), TT_X(HidP_MaxUsageListLength), TT_X(HidP_MaxDataListLength),
    TT_X(HidP_InitializeReportForID), TT_X(HidP_GetData), TT_X(HidP_SetData), TT_X(HidP_UsageListDifference),
    TT_X(HidP_GetExtendedAttributes), TT_X(HidP_TranslateUsagesToI8042ScanCodes), TT_X(HidP_TranslateUsageAndPagesToI8042ScanCodes),
    TT_X(HidP_GetButtonArray), TT_X(HidP_SetButtonArray), TT_X(HidP_GetVersionInternal),
    TT_X(HidD_GetConfiguration), TT_X(HidD_SetConfiguration), TT_X(HidD_GetMsGenreDescriptor), TT_X(HidD_Hello))
