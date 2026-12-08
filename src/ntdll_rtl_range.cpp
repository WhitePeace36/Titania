/*
 * ntdll_rtl_range.cpp: Windows RTL_RANGE_LIST & RTL_RANGE_LIST_ITERATOR implementation
 * (12 non-syscall ntdll exports, Topic 532 Wave 5).
 *
 * Ranges are inclusive [Start, End] over 64-bit unsigned addresses [0, UINT64_MAX].
 * Entries are kept sorted by (Start, End) in RTL_RANGE_LIST::ListHead.
 */
#include "titania.h"
#include <stdint.h>
#include <string.h>

namespace {

constexpr NTSTATUS ST_SUCCESS                = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL           = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_INVALID_PARAMETER      = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_INSUFFICIENT_RESOURCES = (NTSTATUS)0xC000009A;
constexpr NTSTATUS ST_RANGE_LIST_CONFLICT    = (NTSTATUS)0xC0000282;
constexpr NTSTATUS ST_RANGE_NOT_FOUND        = (NTSTATUS)0xC000028C;
constexpr NTSTATUS ST_NO_MORE_ENTRIES        = (NTSTATUS)0x8000001A;

constexpr UCHAR RTL_RANGE_SHARED_   = 0x01;
constexpr UCHAR RTL_RANGE_CONFLICT_ = 0x02;

constexpr ULONG RTL_RANGE_LIST_ADD_IF_CONFLICT_  = 0x00000001u;
constexpr ULONG RTL_RANGE_LIST_ADD_SHARED_       = 0x00000002u;
constexpr ULONG RTL_RANGE_LIST_SHARED_OK_        = 0x00000001u;
constexpr ULONG RTL_RANGE_LIST_NULL_CONFLICT_OK_ = 0x00000002u;

struct LIST_ENTRY_ {
    LIST_ENTRY_ *Flink;
    LIST_ENTRY_ *Blink;
};

/* Windows RTL_RANGE: 8-byte aligned on both x64 and i386 (ULONGLONG alignment) */
struct alignas(8) RTL_RANGE_ {
    alignas(8) ULONGLONG Start;
    alignas(8) ULONGLONG End;
    void *UserData;
    void *Owner;
    UCHAR Attributes;
    UCHAR Flags;
};
static_assert(sizeof(RTL_RANGE_) == (TT_64 ? 40 : 32), "RTL_RANGE layout");
static_assert(offsetof(RTL_RANGE_, Start) == 0 &&
              offsetof(RTL_RANGE_, End) == 8 &&
              offsetof(RTL_RANGE_, UserData) == 16 &&
              offsetof(RTL_RANGE_, Owner) == (TT_64 ? 24 : 20) &&
              offsetof(RTL_RANGE_, Attributes) == (TT_64 ? 32 : 24) &&
              offsetof(RTL_RANGE_, Flags) == (TT_64 ? 33 : 25), "RTL_RANGE offsets");

struct RTL_RANGE_LIST_ {
    LIST_ENTRY_ ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
};
static_assert(sizeof(RTL_RANGE_LIST_) == (TT_64 ? 32 : 20), "RTL_RANGE_LIST layout");
static_assert(offsetof(RTL_RANGE_LIST_, Flags) == (TT_64 ? 16 : 8) &&
              offsetof(RTL_RANGE_LIST_, Count) == (TT_64 ? 20 : 12) &&
              offsetof(RTL_RANGE_LIST_, Stamp) == (TT_64 ? 24 : 16), "RTL_RANGE_LIST offsets");

struct RTL_RANGE_LIST_ITERATOR_ {
    LIST_ENTRY_ *RangeListHead;
    LIST_ENTRY_ *MergedHead;
    void *Current;
    ULONG Stamp;
};
static_assert(sizeof(RTL_RANGE_LIST_ITERATOR_) == (TT_64 ? 32 : 16), "RTL_RANGE_LIST_ITERATOR layout");
static_assert(offsetof(RTL_RANGE_LIST_ITERATOR_, MergedHead) == (TT_64 ? 8 : 4) &&
              offsetof(RTL_RANGE_LIST_ITERATOR_, Current) == (TT_64 ? 16 : 8) &&
              offsetof(RTL_RANGE_LIST_ITERATOR_, Stamp) == (TT_64 ? 24 : 12), "RTL_RANGE_LIST_ITERATOR offsets");

struct RTL_RANGE_ENTRY_ {
    RTL_RANGE_ Range;
    LIST_ENTRY_ ListEntry;
};

typedef BOOLEAN (WINAPI *conflict_cb_t)(void *context, RTL_RANGE_ *range);

inline RTL_RANGE_ENTRY_ *entry_from_link(LIST_ENTRY_ *le)
{
    return (RTL_RANGE_ENTRY_ *)((BYTE *)le - offsetof(RTL_RANGE_ENTRY_, ListEntry));
}

inline RTL_RANGE_LIST_ *list_from_head(LIST_ENTRY_ *head)
{
    return (RTL_RANGE_LIST_ *)((BYTE *)head - offsetof(RTL_RANGE_LIST_, ListHead));
}

inline void list_init(LIST_ENTRY_ *h) { h->Flink = h; h->Blink = h; }
inline bool list_empty(const LIST_ENTRY_ *h) { return h->Flink == h; }

inline void list_insert_before(LIST_ENTRY_ *pos, LIST_ENTRY_ *n)
{
    LIST_ENTRY_ *prev = pos->Blink;
    n->Flink = pos;
    n->Blink = prev;
    prev->Flink = n;
    pos->Blink = n;
}

inline void list_remove(LIST_ENTRY_ *n)
{
    n->Blink->Flink = n->Flink;
    n->Flink->Blink = n->Blink;
    n->Flink = n->Blink = nullptr;
}

inline bool ranges_overlap(ULONGLONG a_start, ULONGLONG a_end, ULONGLONG b_start, ULONGLONG b_end)
{
    return a_start <= b_end && b_start <= a_end;
}

static RTL_RANGE_ENTRY_ *alloc_entry(ULONGLONG start, ULONGLONG end, UCHAR attrs, UCHAR flags,
    void *user_data, void *owner)
{
    RTL_RANGE_ENTRY_ *e = (RTL_RANGE_ENTRY_ *)tt_heap_alloc(sizeof(RTL_RANGE_ENTRY_), true);
    if (!e) return nullptr;
    e->Range.Start = start;
    e->Range.End = end;
    e->Range.UserData = user_data;
    e->Range.Owner = owner;
    e->Range.Attributes = attrs;
    e->Range.Flags = flags;
    return e;
}

static void insert_sorted(RTL_RANGE_LIST_ *list, RTL_RANGE_ENTRY_ *e)
{
    LIST_ENTRY_ *cur = list->ListHead.Flink;
    while (cur != &list->ListHead) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (e->Range.Start < ce->Range.Start ||
            (e->Range.Start == ce->Range.Start && e->Range.End < ce->Range.End))
            break;
        cur = cur->Flink;
    }
    list_insert_before(cur, &e->ListEntry);
    list->Count++;
}

static void free_all_entries(RTL_RANGE_LIST_ *list)
{
    LIST_ENTRY_ *cur = list->ListHead.Flink;
    while (cur && cur != &list->ListHead) {
        LIST_ENTRY_ *next = cur->Flink;
        tt_heap_free(entry_from_link(cur));
        cur = next;
    }
    list_init(&list->ListHead);
    list->Count = 0;
}

static bool entry_conflicts(RTL_RANGE_ENTRY_ *e, ULONG flags, UCHAR attr_mask,
    void *ctx, conflict_cb_t cb)
{
    if ((flags & RTL_RANGE_LIST_SHARED_OK_) && (e->Range.Flags & RTL_RANGE_SHARED_))
        return false;
    if ((flags & RTL_RANGE_LIST_NULL_CONFLICT_OK_) && e->Range.Owner == nullptr)
        return false;
    if ((e->Range.Attributes & attr_mask) != 0)
        return false;
    if (cb && cb(ctx, &e->Range) != FALSE)
        return false;
    return true;
}

static bool align_up_u64(ULONGLONG val, ULONG align, ULONGLONG *out)
{
    if (align <= 1) { *out = val; return true; }
    ULONGLONG rem = val % (ULONGLONG)align;
    if (rem == 0) { *out = val; return true; }
    ULONGLONG add = (ULONGLONG)align - rem;
    if (val > UINT64_MAX - add) return false;
    *out = val + add;
    return true;
}

} // namespace

static WINAPI void tt_RtlInitializeRangeList(RTL_RANGE_LIST_ *list)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list || !tt_probe_write_range(list, sizeof(*list), &st)) return;
    list_init(&list->ListHead);
    list->Flags = 0;
    list->Count = 0;
    list->Stamp = 0;
}

static WINAPI void tt_RtlFreeRangeList(RTL_RANGE_LIST_ *list)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list || !tt_probe_write_range(list, sizeof(*list), &st)) return;
    free_all_entries(list);
    list->Flags = 0;
    list->Stamp++;
}

static WINAPI NTSTATUS tt_RtlCopyRangeList(RTL_RANGE_LIST_ *dst, RTL_RANGE_LIST_ *src)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dst, sizeof(*dst), &st) ||
        !tt_probe_read_range(src, sizeof(*src), &st)) return st;
    if (!list_empty(&dst->ListHead)) return ST_INVALID_PARAMETER;
    for (LIST_ENTRY_ *cur = src->ListHead.Flink; cur != &src->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *se = entry_from_link(cur);
        RTL_RANGE_ENTRY_ *ne = alloc_entry(se->Range.Start, se->Range.End,
            se->Range.Attributes, se->Range.Flags, se->Range.UserData, se->Range.Owner);
        if (!ne) {
            free_all_entries(dst);
            return ST_INSUFFICIENT_RESOURCES;
        }
        list_insert_before(&dst->ListHead, &ne->ListEntry);
        dst->Count++;
    }
    dst->Flags = src->Flags;
    dst->Stamp = src->Stamp;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAddRange(RTL_RANGE_LIST_ *list, ULONGLONG start, ULONGLONG end,
    UCHAR attrs, ULONG flags, void *user_data, void *owner)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(list, sizeof(*list), &st)) return st;
    if (start > end) return ST_INVALID_PARAMETER;
    if (flags & ~(RTL_RANGE_LIST_ADD_IF_CONFLICT_ | RTL_RANGE_LIST_ADD_SHARED_))
        return ST_INVALID_PARAMETER;

    bool want_shared = (flags & RTL_RANGE_LIST_ADD_SHARED_) != 0;
    bool allow_conflict = (flags & RTL_RANGE_LIST_ADD_IF_CONFLICT_) != 0;
    bool had_conflict = false;

    for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur != &list->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > end) break;
        if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End)) {
            bool both_shared = want_shared && ((ce->Range.Flags & RTL_RANGE_SHARED_) != 0);
            if (!both_shared) {
                if (!allow_conflict) return ST_RANGE_LIST_CONFLICT;
                had_conflict = true;
            }
        }
    }

    UCHAR eflags = (UCHAR)((want_shared ? RTL_RANGE_SHARED_ : 0) |
                           (had_conflict ? RTL_RANGE_CONFLICT_ : 0));
    RTL_RANGE_ENTRY_ *ne = alloc_entry(start, end, attrs, eflags, user_data, owner);
    if (!ne) return ST_INSUFFICIENT_RESOURCES;

    if (had_conflict) {
        for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur != &list->ListHead; cur = cur->Flink) {
            RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
            if (ce->Range.Start > end) break;
            if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End)) {
                bool both_shared = want_shared && ((ce->Range.Flags & RTL_RANGE_SHARED_) != 0);
                if (!both_shared) ce->Range.Flags |= RTL_RANGE_CONFLICT_;
            }
        }
    }

    insert_sorted(list, ne);
    list->Stamp++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteRange(RTL_RANGE_LIST_ *list, ULONGLONG start, ULONGLONG end, void *owner)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(list, sizeof(*list), &st)) return st;
    if (start > end) return ST_INVALID_PARAMETER;

    bool found = false;
    LIST_ENTRY_ *cur = list->ListHead.Flink;
    while (cur != &list->ListHead) {
        LIST_ENTRY_ *next = cur->Flink;
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > end) break;
        if (ce->Range.Owner == owner && ranges_overlap(start, end, ce->Range.Start, ce->Range.End)) {
            if (ce->Range.Start >= start && ce->Range.End <= end) {
                list_remove(cur);
                tt_heap_free(ce);
                list->Count--;
                found = true;
            } else if (ce->Range.Start < start && ce->Range.End > end) {
                /* Split into [ce.Start, start - 1] and [end + 1, ce.End] */
                RTL_RANGE_ENTRY_ *right = alloc_entry(end + 1, ce->Range.End,
                    ce->Range.Attributes, ce->Range.Flags, ce->Range.UserData, ce->Range.Owner);
                if (!right) {
                    if (found) list->Stamp++;
                    return ST_INSUFFICIENT_RESOURCES;
                }
                ce->Range.End = start - 1;
                insert_sorted(list, right);
                found = true;
            } else if (ce->Range.Start < start) {
                ce->Range.End = start - 1;
                found = true;
            } else {
                /* Shrink from left: re-sort because Start increases */
                ULONGLONG new_start = end + 1;
                list_remove(cur);
                list->Count--;
                ce->Range.Start = new_start;
                insert_sorted(list, ce);
                found = true;
            }
        }
        cur = next;
    }
    if (!found) return ST_RANGE_NOT_FOUND;
    list->Stamp++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteOwnersRanges(RTL_RANGE_LIST_ *list, void *owner)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(list, sizeof(*list), &st)) return st;

    bool removed = false;
    LIST_ENTRY_ *cur = list->ListHead.Flink;
    while (cur != &list->ListHead) {
        LIST_ENTRY_ *next = cur->Flink;
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Owner == owner) {
            list_remove(cur);
            tt_heap_free(ce);
            list->Count--;
            removed = true;
        }
        cur = next;
    }
    if (removed) list->Stamp++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetFirstRange(RTL_RANGE_LIST_ *list, RTL_RANGE_LIST_ITERATOR_ *iter,
    RTL_RANGE_ **range_out)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list || !iter || !range_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(list, sizeof(*list), &st) ||
        !tt_probe_write_range(iter, sizeof(*iter), &st) ||
        !tt_probe_write_val(range_out, (RTL_RANGE_ *)nullptr, &st)) return st;

    iter->RangeListHead = &list->ListHead;
    iter->MergedHead = nullptr;
    iter->Stamp = list->Stamp;
    if (list_empty(&list->ListHead)) {
        iter->Current = nullptr;
        return ST_NO_MORE_ENTRIES;
    }
    RTL_RANGE_ENTRY_ *first = entry_from_link(list->ListHead.Flink);
    iter->Current = first;
    *range_out = &first->Range;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetNextRange(RTL_RANGE_LIST_ITERATOR_ *iter, RTL_RANGE_ **range_out,
    BOOLEAN move_forwards)
{
    NTSTATUS st = ST_SUCCESS;
    if (!iter || !range_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(iter, sizeof(*iter), &st) ||
        !tt_probe_write_val(range_out, (RTL_RANGE_ *)nullptr, &st)) return st;
    if (!iter->RangeListHead) return ST_INVALID_PARAMETER;

    RTL_RANGE_LIST_ *list = list_from_head(iter->RangeListHead);
    if (!tt_probe_read_range(list, sizeof(*list), &st)) return st;
    if (iter->Stamp != list->Stamp) return ST_INVALID_PARAMETER;
    if (!iter->Current) return ST_NO_MORE_ENTRIES;

    RTL_RANGE_ENTRY_ *cur = (RTL_RANGE_ENTRY_ *)iter->Current;
    LIST_ENTRY_ *next = move_forwards ? cur->ListEntry.Flink : cur->ListEntry.Blink;
    if (!next || next == iter->RangeListHead) {
        iter->Current = nullptr;
        return ST_NO_MORE_ENTRIES;
    }
    RTL_RANGE_ENTRY_ *ne = entry_from_link(next);
    iter->Current = ne;
    *range_out = &ne->Range;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlIsRangeAvailable(RTL_RANGE_LIST_ *list, ULONGLONG start, ULONGLONG end,
    ULONG flags, UCHAR attr_mask, void *ctx, conflict_cb_t cb, BOOLEAN *available)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list || !available) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(list, sizeof(*list), &st) ||
        !tt_probe_write_val(available, (BOOLEAN)FALSE, &st)) return st;
    if (start > end) return ST_INVALID_PARAMETER;

    for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur != &list->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > end) break;
        if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End)) {
            if (entry_conflicts(ce, flags, attr_mask, ctx, cb)) {
                *available = FALSE;
                return ST_SUCCESS;
            }
        }
    }
    *available = TRUE;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFindRange(RTL_RANGE_LIST_ *list, ULONGLONG minimum, ULONGLONG maximum,
    ULONG length, ULONG alignment, ULONG flags, UCHAR attr_mask, void *ctx, conflict_cb_t cb,
    ULONGLONG *start_out)
{
    NTSTATUS st = ST_SUCCESS;
    if (!list || !start_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(list, sizeof(*list), &st) ||
        !tt_probe_write_val(start_out, (ULONGLONG)0, &st)) return st;
    if (length == 0 || alignment == 0 || minimum > maximum) return ST_INVALID_PARAMETER;
    if (maximum - minimum < (ULONGLONG)(length - 1)) return ST_UNSUCCESSFUL;

    ULONGLONG cand = 0;
    if (!align_up_u64(minimum, alignment, &cand)) return ST_UNSUCCESSFUL;

    for (;;) {
        if (cand > maximum || maximum - cand < (ULONGLONG)(length - 1))
            return ST_UNSUCCESSFUL;
        ULONGLONG cand_end = cand + (ULONGLONG)(length - 1);
        ULONGLONG blocker_end = 0;
        bool blocked = false;
        for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur != &list->ListHead; cur = cur->Flink) {
            RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
            if (ce->Range.Start > cand_end) break;
            if (ranges_overlap(cand, cand_end, ce->Range.Start, ce->Range.End)) {
                if (entry_conflicts(ce, flags, attr_mask, ctx, cb)) {
                    if (!blocked || ce->Range.End > blocker_end) blocker_end = ce->Range.End;
                    blocked = true;
                }
            }
        }
        if (!blocked) {
            *start_out = cand;
            return ST_SUCCESS;
        }
        if (blocker_end == UINT64_MAX) return ST_UNSUCCESSFUL;
        if (!align_up_u64(blocker_end + 1, alignment, &cand)) return ST_UNSUCCESSFUL;
    }
}

static WINAPI NTSTATUS tt_RtlMergeRangeLists(RTL_RANGE_LIST_ *merged, RTL_RANGE_LIST_ *list1,
    RTL_RANGE_LIST_ *list2, ULONG flags)
{
    NTSTATUS st = ST_SUCCESS;
    if (!merged || !list1 || !list2) return ST_INVALID_PARAMETER;
    if (merged == list1 || merged == list2) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(merged, sizeof(*merged), &st) ||
        !tt_probe_read_range(list1, sizeof(*list1), &st) ||
        !tt_probe_read_range(list2, sizeof(*list2), &st)) return st;
    if (!list_empty(&merged->ListHead)) return ST_INVALID_PARAMETER;

    st = tt_RtlCopyRangeList(merged, list1);
    if (st != ST_SUCCESS) return st;

    for (LIST_ENTRY_ *cur = list2->ListHead.Flink; cur != &list2->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *se = entry_from_link(cur);
        ULONG add_flags = (flags & RTL_RANGE_LIST_ADD_IF_CONFLICT_) |
                          ((se->Range.Flags & RTL_RANGE_SHARED_) ? RTL_RANGE_LIST_ADD_SHARED_ : 0);
        st = tt_RtlAddRange(merged, se->Range.Start, se->Range.End, se->Range.Attributes,
                            add_flags, se->Range.UserData, se->Range.Owner);
        if (st != ST_SUCCESS) {
            free_all_entries(merged);
            return st;
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlInvertRangeList(RTL_RANGE_LIST_ *inverted, RTL_RANGE_LIST_ *list)
{
    NTSTATUS st = ST_SUCCESS;
    if (!inverted || !list) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(inverted, sizeof(*inverted), &st) ||
        !tt_probe_read_range(list, sizeof(*list), &st)) return st;
    if (!list_empty(&inverted->ListHead)) return ST_INVALID_PARAMETER;

    ULONGLONG cur_pos = 0;
    bool reached_max = false;
    for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur != &list->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > cur_pos) {
            RTL_RANGE_ENTRY_ *gap = alloc_entry(cur_pos, ce->Range.Start - 1, 0, 0, nullptr, nullptr);
            if (!gap) {
                free_all_entries(inverted);
                return ST_INSUFFICIENT_RESOURCES;
            }
            list_insert_before(&inverted->ListHead, &gap->ListEntry);
            inverted->Count++;
        }
        if (ce->Range.End == UINT64_MAX) {
            reached_max = true;
            break;
        }
        if (ce->Range.End + 1 > cur_pos) cur_pos = ce->Range.End + 1;
    }
    if (!reached_max) {
        RTL_RANGE_ENTRY_ *tail = alloc_entry(cur_pos, UINT64_MAX, 0, 0, nullptr, nullptr);
        if (!tail) {
            free_all_entries(inverted);
            return ST_INSUFFICIENT_RESOURCES;
        }
        list_insert_before(&inverted->ListHead, &tail->ListEntry);
        inverted->Count++;
    }
    inverted->Stamp++;
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_rtl_range,
    TT_X(RtlInitializeRangeList), TT_X(RtlFreeRangeList), TT_X(RtlCopyRangeList),
    TT_X(RtlAddRange), TT_X(RtlDeleteRange), TT_X(RtlDeleteOwnersRanges),
    TT_X(RtlFindRange), TT_X(RtlGetFirstRange), TT_X(RtlGetNextRange),
    TT_X(RtlIsRangeAvailable), TT_X(RtlMergeRangeLists), TT_X(RtlInvertRangeList))
