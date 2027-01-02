/*
 * ntdll_rtl_range.cpp: Windows RTL_RANGE_LIST & RTL_RANGE_LIST_ITERATOR implementation
 * (12 non-syscall ntdll exports, Topic 532 Wave 5).
 *
 * Ranges are inclusive [Start, End] over 64-bit unsigned addresses [0, UINT64_MAX].
 * Entries are kept sorted by (Start, End) in RTL_RANGE_LIST::ListHead.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/crc32.h"
#include "util/guest_copy.h"
#include "util/guid.h"
#include "util/base64.h"
#include "util/popcount.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <atomic>
#include <memory>
#include <new>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

constexpr NTSTATUS ST_SUCCESS                = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL           = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005;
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

static bool entry_exempt(const RTL_RANGE_ &r, ULONG flags, UCHAR attr_mask)
{
    if ((flags & RTL_RANGE_LIST_SHARED_OK_) && (r.Flags & RTL_RANGE_SHARED_))
        return true;
    if ((flags & RTL_RANGE_LIST_NULL_CONFLICT_OK_) && r.Owner == nullptr)
        return true;
    if ((r.Attributes & attr_mask) != 0)
        return true;
    return false;
}

static bool collect_overlapping_ranges(RTL_RANGE_LIST_ *list, ULONGLONG start, ULONGLONG end,
    ULONG flags, UCHAR attr_mask, RTL_RANGE_ *local, size_t local_cap,
    RTL_RANGE_ **heap_out, size_t *count_out)
{
    *heap_out = nullptr;
    size_t count = 0;
    for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur && cur != &list->ListHead; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > end) break;
        if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End) &&
            !entry_exempt(ce->Range, flags, attr_mask))
            count++;
    }
    *count_out = count;
    if (count == 0) return true;
    RTL_RANGE_ *dst = local;
    if (count > local_cap) {
        size_t bytes = 0;
        if (!tt::checked_mul(count, sizeof(RTL_RANGE_), &bytes)) return false;
        dst = (RTL_RANGE_ *)malloc(bytes);
        if (!dst) return false;
        *heap_out = dst;
    }
    size_t idx = 0;
    for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur && cur != &list->ListHead && idx < count; cur = cur->Flink) {
        RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
        if (ce->Range.Start > end) break;
        if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End) &&
            !entry_exempt(ce->Range, flags, attr_mask))
            dst[idx++] = ce->Range;
    }
    *count_out = idx;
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

    if (!cb) {
        for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur && cur != &list->ListHead; cur = cur->Flink) {
            RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
            if (ce->Range.Start > end) break;
            if (ranges_overlap(start, end, ce->Range.Start, ce->Range.End) &&
                !entry_exempt(ce->Range, flags, attr_mask)) {
                BOOLEAN no = FALSE;
                return tt_poke_copy(available, &no, sizeof(no)) ? ST_SUCCESS : (NTSTATUS)0xC0000005u;
            }
        }
        BOOLEAN yes = TRUE;
        return tt_poke_copy(available, &yes, sizeof(yes)) ? ST_SUCCESS : (NTSTATUS)0xC0000005u;
    }

    RTL_RANGE_ local_snap[16];
    RTL_RANGE_ *heap_snap = nullptr;
    size_t count = 0;
    if (!collect_overlapping_ranges(list, start, end, flags, attr_mask, local_snap, 16, &heap_snap, &count))
        return ST_INSUFFICIENT_RESOURCES;
    tt::Malloc<RTL_RANGE_> snap_guard(heap_snap);
    tt::UnwindUndo snap_undo(heap_snap, free);

    if (count > 0) {
        if (!tt_code_callable((const void *)cb)) return (NTSTATUS)0xC0000005u;
        tt::GuestScratch<RTL_RANGE_> range_sc;
        if (!range_sc) return ST_INSUFFICIENT_RESOURCES;
        tt::UnwindUndo sc_undo(range_sc.heap ? (void *)range_sc.get() : nullptr,
                               [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
        const RTL_RANGE_ *snap = heap_snap ? heap_snap : local_snap;
        for (size_t i = 0; i < count; i++) {
            *range_sc.get() = snap[i];
            BOOLEAN ok;
            { tt::AppCall app; ok = cb(ctx, range_sc.get()); }
            if (ok == FALSE) {
                BOOLEAN no = FALSE;
                return tt_poke_copy(available, &no, sizeof(no)) ? ST_SUCCESS : (NTSTATUS)0xC0000005u;
            }
        }
    }
    BOOLEAN yes = TRUE;
    return tt_poke_copy(available, &yes, sizeof(yes)) ? ST_SUCCESS : (NTSTATUS)0xC0000005u;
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

    for (bool first_iter = true;; first_iter = false) {
        if (cand > maximum || maximum - cand < (ULONGLONG)(length - 1))
            return ST_UNSUCCESSFUL;
        ULONGLONG cand_end = cand + (ULONGLONG)(length - 1);
        ULONGLONG blocker_end = 0;
        bool blocked = false;
        if (!cb) {
            for (LIST_ENTRY_ *cur = list->ListHead.Flink; cur && cur != &list->ListHead; cur = cur->Flink) {
                RTL_RANGE_ENTRY_ *ce = entry_from_link(cur);
                if (ce->Range.Start > cand_end) break;
                if (ranges_overlap(cand, cand_end, ce->Range.Start, ce->Range.End) &&
                    !entry_exempt(ce->Range, flags, attr_mask)) {
                    if (!blocked || ce->Range.End > blocker_end) blocker_end = ce->Range.End;
                    blocked = true;
                }
            }
        } else {
            if (!first_iter && !tt_probe_read_range(list, sizeof(*list), &st)) return st;
            RTL_RANGE_ local_snap[16];
            RTL_RANGE_ *heap_snap = nullptr;
            size_t count = 0;
            if (!collect_overlapping_ranges(list, cand, cand_end, flags, attr_mask, local_snap, 16, &heap_snap, &count))
                return ST_INSUFFICIENT_RESOURCES;
            tt::Malloc<RTL_RANGE_> snap_guard(heap_snap);
            tt::UnwindUndo snap_undo(heap_snap, free);
            if (count > 0) {
                if (!tt_code_callable((const void *)cb)) return (NTSTATUS)0xC0000005u;
                tt::GuestScratch<RTL_RANGE_> range_sc;
                if (!range_sc) return ST_INSUFFICIENT_RESOURCES;
                tt::UnwindUndo sc_undo(range_sc.heap ? (void *)range_sc.get() : nullptr,
                                       [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
                const RTL_RANGE_ *snap = heap_snap ? heap_snap : local_snap;
                for (size_t i = 0; i < count; i++) {
                    *range_sc.get() = snap[i];
                    BOOLEAN ok;
                    { tt::AppCall app; ok = cb(ctx, range_sc.get()); }
                    if (ok == FALSE) {
                        if (!blocked || snap[i].End > blocker_end) blocker_end = snap[i].End;
                        blocked = true;
                    }
                }
            }
        }
        if (!blocked) {
            return tt_poke_copy(start_out, &cand, sizeof(cand)) ? ST_SUCCESS : (NTSTATUS)0xC0000005u;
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

/* ================================================================== BitMap (10) & BitMapEx (18) */

namespace {

struct RTL_BITMAP_ {
    ULONG SizeOfBitMap;
    ULONG *Buffer;
};
struct RTL_BITMAP_EX_ {
    ULONG64 SizeOfBitMap;
    ULONG64 *Buffer;
};

inline bool bm_test32(const RTL_BITMAP_ *b, ULONG idx)
{
    return (b->Buffer[idx >> 5] >> (idx & 31u)) & 1u;
}
inline void bm_set32(RTL_BITMAP_ *b, ULONG idx)
{
    b->Buffer[idx >> 5] |= (1u << (idx & 31u));
}
inline void bm_clr32(RTL_BITMAP_ *b, ULONG idx)
{
    b->Buffer[idx >> 5] &= ~(1u << (idx & 31u));
}

inline bool bm_test64(const RTL_BITMAP_EX_ *b, ULONG64 idx)
{
    return (b->Buffer[idx >> 6] >> (idx & 63u)) & 1ULL;
}
inline void bm_set64(RTL_BITMAP_EX_ *b, ULONG64 idx)
{
    b->Buffer[idx >> 6] |= (1ULL << (idx & 63u));
}
inline void bm_clr64(RTL_BITMAP_EX_ *b, ULONG64 idx)
{
    b->Buffer[idx >> 6] &= ~(1ULL << (idx & 63u));
}

} // namespace

static WINAPI void tt_RtlSetBit(RTL_BITMAP_ *b, ULONG bit)
{
    if (b && b->Buffer && bit < b->SizeOfBitMap) bm_set32(b, bit);
}

static WINAPI void tt_RtlClearBit(RTL_BITMAP_ *b, ULONG bit)
{
    if (b && b->Buffer && bit < b->SizeOfBitMap) bm_clr32(b, bit);
}

static WINAPI BOOLEAN tt_RtlTestBit(const RTL_BITMAP_ *b, ULONG bit)
{
    if (!b || !b->Buffer || bit >= b->SizeOfBitMap) return FALSE;
    return bm_test32(b, bit) ? TRUE : FALSE;
}

static WINAPI void tt_RtlCopyBitMap(const RTL_BITMAP_ *src, RTL_BITMAP_ *dst, ULONG start_bit)
{
    if (!src || !dst || !src->Buffer || !dst->Buffer || start_bit >= dst->SizeOfBitMap) return;
    ULONG count = std::min(src->SizeOfBitMap, dst->SizeOfBitMap - start_bit);
    for (ULONG i = 0; i < count; i++) {
        if (bm_test32(src, i)) bm_set32(dst, start_bit + i);
        else bm_clr32(dst, start_bit + i);
    }
}

static WINAPI void tt_RtlExtractBitMap(const RTL_BITMAP_ *src, RTL_BITMAP_ *dst, ULONG start_bit, ULONG count)
{
    if (!src || !dst || !src->Buffer || !dst->Buffer || start_bit >= src->SizeOfBitMap) return;
    ULONG n = std::min({ count, src->SizeOfBitMap - start_bit, dst->SizeOfBitMap });
    for (ULONG i = 0; i < n; i++) {
        if (bm_test32(src, start_bit + i)) bm_set32(dst, i);
        else bm_clr32(dst, i);
    }
}

static WINAPI void tt_RtlInterlockedSetBitRun(RTL_BITMAP_ *b, ULONG start, ULONG count)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return;
    ULONG end = (count > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + count;
    for (ULONG i = start; i < end; i++)
        __atomic_fetch_or(&b->Buffer[i >> 5], (ULONG)(1u << (i & 31u)), __ATOMIC_SEQ_CST);
}

static WINAPI void tt_RtlInterlockedClearBitRun(RTL_BITMAP_ *b, ULONG start, ULONG count)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return;
    ULONG end = (count > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + count;
    for (ULONG i = start; i < end; i++)
        __atomic_fetch_and(&b->Buffer[i >> 5], ~(ULONG)(1u << (i & 31u)), __ATOMIC_SEQ_CST);
}

static WINAPI ULONG tt_RtlNumberOfSetBitsInRange(const RTL_BITMAP_ *b, ULONG start, ULONG len)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return 0;
    ULONG end = (len > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + len;
    ULONG cnt = 0;
    for (ULONG i = start; i < end; i++) if (bm_test32(b, i)) cnt++;
    return cnt;
}

static WINAPI ULONG tt_RtlNumberOfClearBitsInRange(const RTL_BITMAP_ *b, ULONG start, ULONG len)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return 0;
    ULONG end = (len > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + len;
    return (end - start) - tt_RtlNumberOfSetBitsInRange(b, start, end - start);
}

static WINAPI TT_NOSP SIZE_T tt_RtlNumberOfSetBitsUlongPtr(ULONG_PTR target)
{
    return (SIZE_T)tt_popcount64((uint64_t)target);
}

static WINAPI void tt_RtlInitializeBitMapEx(RTL_BITMAP_EX_ *b, ULONG64 *buf, ULONG64 size)
{
    if (!b) return;
    b->SizeOfBitMap = size;
    b->Buffer = buf;
}

static WINAPI void tt_RtlSetBitEx(RTL_BITMAP_EX_ *b, ULONG64 bit)
{
    if (b && b->Buffer && bit < b->SizeOfBitMap) bm_set64(b, bit);
}

static WINAPI void tt_RtlClearBitEx(RTL_BITMAP_EX_ *b, ULONG64 bit)
{
    if (b && b->Buffer && bit < b->SizeOfBitMap) bm_clr64(b, bit);
}

static WINAPI BOOLEAN tt_RtlTestBitEx(const RTL_BITMAP_EX_ *b, ULONG64 bit)
{
    if (!b || !b->Buffer || bit >= b->SizeOfBitMap) return FALSE;
    return bm_test64(b, bit) ? TRUE : FALSE;
}

static WINAPI void tt_RtlSetAllBitsEx(RTL_BITMAP_EX_ *b)
{
    if (!b || !b->Buffer || !b->SizeOfBitMap) return;
    ULONG64 words = (b->SizeOfBitMap + 63ULL) >> 6;
    memset(b->Buffer, 0xFF, (size_t)(words * 8ULL));
}

static WINAPI void tt_RtlClearAllBitsEx(RTL_BITMAP_EX_ *b)
{
    if (!b || !b->Buffer || !b->SizeOfBitMap) return;
    ULONG64 words = (b->SizeOfBitMap + 63ULL) >> 6;
    memset(b->Buffer, 0, (size_t)(words * 8ULL));
}

static WINAPI void tt_RtlSetBitsEx(RTL_BITMAP_EX_ *b, ULONG64 start, ULONG64 count)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return;
    ULONG64 end = (count > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + count;
    for (ULONG64 i = start; i < end; i++) bm_set64(b, i);
}

static WINAPI void tt_RtlClearBitsEx(RTL_BITMAP_EX_ *b, ULONG64 start, ULONG64 count)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return;
    ULONG64 end = (count > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + count;
    for (ULONG64 i = start; i < end; i++) bm_clr64(b, i);
}

static WINAPI BOOLEAN tt_RtlAreBitsClearEx(const RTL_BITMAP_EX_ *b, ULONG64 start, ULONG64 len)
{
    if (!b || !b->Buffer || !len || start >= b->SizeOfBitMap || len > b->SizeOfBitMap - start) return FALSE;
    for (ULONG64 i = start; i < start + len; i++) if (bm_test64(b, i)) return FALSE;
    return TRUE;
}

static WINAPI ULONG64 tt_RtlFindClearBitsEx(const RTL_BITMAP_EX_ *b, ULONG64 needed, ULONG64 hint)
{
    if (!b || !b->Buffer || needed > b->SizeOfBitMap) return ~0ULL;
    if (needed == 0) return hint < b->SizeOfBitMap ? hint : 0;
    if (hint >= b->SizeOfBitMap) hint = 0;
    for (int pass = 0; pass < 2; pass++) {
        ULONG64 lo = (pass == 0) ? hint : 0;
        ULONG64 hi = (pass == 0) ? b->SizeOfBitMap : std::min(b->SizeOfBitMap, hint + needed - 1);
        ULONG64 run = 0;
        for (ULONG64 i = lo; i < hi; i++) {
            if (!bm_test64(b, i)) {
                if (++run == needed) return i + 1 - needed;
            } else {
                run = 0;
            }
        }
    }
    return ~0ULL;
}

static WINAPI ULONG64 tt_RtlFindClearBitsAndSetEx(RTL_BITMAP_EX_ *b, ULONG64 needed, ULONG64 hint)
{
    ULONG64 pos = tt_RtlFindClearBitsEx(b, needed, hint);
    if (pos != ~0ULL) tt_RtlSetBitsEx(b, pos, needed);
    return pos;
}

static WINAPI ULONG64 tt_RtlFindSetBitsEx(const RTL_BITMAP_EX_ *b, ULONG64 needed, ULONG64 hint)
{
    if (!b || !b->Buffer || needed > b->SizeOfBitMap) return ~0ULL;
    if (needed == 0) return hint < b->SizeOfBitMap ? hint : 0;
    if (hint >= b->SizeOfBitMap) hint = 0;
    for (int pass = 0; pass < 2; pass++) {
        ULONG64 lo = (pass == 0) ? hint : 0;
        ULONG64 hi = (pass == 0) ? b->SizeOfBitMap : std::min(b->SizeOfBitMap, hint + needed - 1);
        ULONG64 run = 0;
        for (ULONG64 i = lo; i < hi; i++) {
            if (bm_test64(b, i)) {
                if (++run == needed) return i + 1 - needed;
            } else {
                run = 0;
            }
        }
    }
    return ~0ULL;
}

static WINAPI ULONG64 tt_RtlFindSetBitsAndClearEx(RTL_BITMAP_EX_ *b, ULONG64 needed, ULONG64 hint)
{
    ULONG64 pos = tt_RtlFindSetBitsEx(b, needed, hint);
    if (pos != ~0ULL) tt_RtlClearBitsEx(b, pos, needed);
    return pos;
}

static WINAPI TT_NOSP ULONG64 tt_RtlNumberOfSetBitsEx(const RTL_BITMAP_EX_ *b)
{
    if (!b || !b->Buffer || !b->SizeOfBitMap) return 0;
    ULONG64 full = b->SizeOfBitMap >> 6;
    ULONG64 cnt = 0;
    for (ULONG64 i = 0; i < full; i++) cnt += (ULONG64)tt_popcount64(b->Buffer[i]);
    ULONG64 rem = b->SizeOfBitMap & 63ULL;
    if (rem) cnt += (ULONG64)tt_popcount64(b->Buffer[full] & ((1ULL << rem) - 1ULL));
    return cnt;
}

static WINAPI TT_NOSP ULONG64 tt_RtlNumberOfClearBitsEx(const RTL_BITMAP_EX_ *b)
{
    if (!b || !b->Buffer) return 0;
    return b->SizeOfBitMap - tt_RtlNumberOfSetBitsEx(b);
}

static WINAPI void tt_RtlInterlockedClearBitRunEx(RTL_BITMAP_EX_ *b, ULONG64 start, ULONG64 count)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return;
    ULONG64 end = (count > b->SizeOfBitMap - start) ? b->SizeOfBitMap : start + count;
    for (ULONG64 i = start; i < end; i++)
        __atomic_fetch_and(&b->Buffer[i >> 6], ~(1ULL << (i & 63u)), __ATOMIC_SEQ_CST);
}

static WINAPI ULONG64 tt_RtlLengthCurrentClearRunForwardEx(const RTL_BITMAP_EX_ *b, ULONG64 start)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return 0;
    ULONG64 len = 0;
    while (start + len < b->SizeOfBitMap && !bm_test64(b, start + len)) len++;
    return len;
}

static WINAPI ULONG64 tt_RtlLengthCurrentClearRunBackwardEx(const RTL_BITMAP_EX_ *b, ULONG64 start)
{
    if (!b || !b->Buffer || start >= b->SizeOfBitMap) return 0;
    ULONG64 len = 0;
    while (len <= start && !bm_test64(b, start - len)) len++;
    return len;
}

/* ================================================================== Dynamic HashTable (18) */

namespace {

struct HT_ENTRY_ {
    LIST_ENTRY_ Linkage;
    ULONG_PTR Signature;
};
struct HT_CONTEXT_ {
    LIST_ENTRY_ *ChainHead;
    LIST_ENTRY_ *PrevLinkage;
    ULONG_PTR Signature;
};
struct HT_ENUM_ {
    HT_ENTRY_ HashEntry;
    LIST_ENTRY_ *ChainHead;
    ULONG BucketIndex;
};
struct HT_TABLE_ {
    ULONG Flags;
    ULONG Shift;
    ULONG TableSize;
    ULONG Pivot;
    ULONG DivisorMask;
    ULONG NumEntries;
    ULONG NonEmptyBuckets;
    ULONG NumEnumerators;
    void *Directory; /* LIST_ENTRY_ *buckets */
};

inline bool ht_valid(const HT_TABLE_ &ht)
{
    return ht.Directory != nullptr && ht.TableSize != 0u;
}
inline LIST_ENTRY_ *ht_bucket(const HT_TABLE_ &ht, ULONG idx)
{
    return (LIST_ENTRY_ *)((uintptr_t)ht.Directory + (uintptr_t)(idx % ht.TableSize) * sizeof(LIST_ENTRY_));
}
inline ULONG ht_idx(const HT_TABLE_ &ht, ULONG_PTR sig)
{
    return (ULONG)((sig ^ (sig >> 16)) % ht.TableSize);
}
inline bool ht_peek_le(const LIST_ENTRY_ *p, LIST_ENTRY_ *out)
{
    return p && tt_peek_copy(out, p, sizeof(*out));
}
inline WINAPI __attribute__((always_inline)) bool ht_list_insert_before(LIST_ENTRY_ *pos, LIST_ENTRY_ *n)
{
    LIST_ENTRY_ pos_le = {};
    if (!ht_peek_le(pos, &pos_le) || !pos_le.Blink) return false;
    LIST_ENTRY_ *prev = pos_le.Blink;
    if (!tt_mem_writable(n, sizeof(*n)) ||
        !tt_mem_writable(pos, sizeof(*pos)) ||
        !tt_mem_writable(prev, sizeof(*prev)))
        return false;
    LIST_ENTRY_ n_le = { pos, prev };
    if (!tt_poke_copy(n, &n_le, sizeof n_le)) return false;
    if (!tt_poke(&prev->Flink, n)) return false;
    if (!tt_poke(&pos->Blink, n)) return false;
    return true;
}
inline bool ht_list_remove(LIST_ENTRY_ *n, LIST_ENTRY_ **prev_out, LIST_ENTRY_ **next_out)
{
    LIST_ENTRY_ n_le = {};
    if (!ht_peek_le(n, &n_le) || !n_le.Flink || !n_le.Blink) return false;
    LIST_ENTRY_ *prev = n_le.Blink;
    LIST_ENTRY_ *next = n_le.Flink;
    if (!tt_mem_writable(n, sizeof(*n)) ||
        !tt_mem_writable(prev, sizeof(*prev)) ||
        !tt_mem_writable(next, sizeof(*next)))
        return false;
    if (!tt_poke(&prev->Flink, next)) return false;
    if (!tt_poke(&next->Blink, prev)) return false;
    LIST_ENTRY_ zero_le = { nullptr, nullptr };
    (void)tt_poke_copy(n, &zero_le, sizeof zero_le);
    *prev_out = prev;
    *next_out = next;
    return true;
}
inline LIST_ENTRY_ *ht_advance_hare(LIST_ENTRY_ *hare, const LIST_ENTRY_ *head)
{
    if (!hare || hare == head) return nullptr;
    LIST_ENTRY_ h1 = {};
    if (!ht_peek_le(hare, &h1) || !h1.Flink || h1.Flink == head) return nullptr;
    LIST_ENTRY_ h2 = {};
    if (!ht_peek_le(h1.Flink, &h2)) return nullptr;
    return h2.Flink;
}

constexpr size_t kHtShards = 64;
struct HtOwned {
    void *dir;
    ULONG sz;
    bool own_ht;
};
struct alignas(64) HtShard {
    tt::FastRwLock rw;
    std::unordered_map<void *, HtOwned> map;
};
HtShard g_ht_shards[kHtShards];
inline size_t ht_shard_idx(const void *ht)
{
    uintptr_t v = (uintptr_t)ht;
    return ((v >> 4) ^ (v >> 12)) & (kHtShards - 1u);
}

} // namespace

static WINAPI BOOLEAN tt_RtlCreateHashTableEx(HT_TABLE_ **out_ht, ULONG init_size, ULONG shift, ULONG flags)
{
    if (!out_ht || !tt_mem_writable(out_ht, sizeof(*out_ht))) return FALSE;
    ULONG sz = 128u;
    if (init_size > sz) {
        if (init_size > 0x80000000u) return FALSE;
        while (sz < init_size) sz <<= 1;
    }
    size_t dir_bytes = 0;
    if (__builtin_mul_overflow((size_t)sz, sizeof(LIST_ENTRY_), &dir_bytes) ||
        !tt::can_alloc_hw(dir_bytes))
        return FALSE;
    HT_TABLE_ *ht = nullptr;
    if (!tt_peek_copy(&ht, out_ht, sizeof ht)) return FALSE;
    bool owned = false;
    if (!ht) {
        ht = (HT_TABLE_ *)tt_heap_alloc(sizeof(HT_TABLE_), true);
        if (!ht) return FALSE;
        owned = true;
    } else {
        if (!tt_mem_writable(ht, sizeof(HT_TABLE_))) return FALSE;
    }
    LIST_ENTRY_ *buckets = (LIST_ENTRY_ *)tt_heap_alloc(dir_bytes, true);
    if (!buckets) { if (owned) tt_heap_free(ht); return FALSE; }
    for (ULONG i = 0; i < sz; i++) { buckets[i].Flink = &buckets[i]; buckets[i].Blink = &buckets[i]; }
    HT_TABLE_ tmp = {};
    tmp.Flags = (flags & ~1u) | (owned ? 1u : 0u);
    tmp.Shift = shift;
    tmp.TableSize = sz;
    tmp.DivisorMask = sz - 1u;
    tmp.Directory = buckets;
    bool tracked = true;
    HtShard &sh = g_ht_shards[ht_shard_idx(ht)];
    {
        tt::ScopedFastWrLock l(sh.rw);
        auto it = sh.map.find(ht);
        if (it != sh.map.end()) {
            it->second = { buckets, sz, owned };
        } else if (!tt::try_hash_insert_probe(sh.map)) {
            tracked = false;
        } else {
            sh.map.emplace(ht, HtOwned{ buckets, sz, owned });
        }
    }
    if (!tracked) {
        tt_heap_free(buckets);
        if (owned) tt_heap_free(ht);
        return FALSE;
    }
    bool ok = tt_poke_copy(ht, &tmp, sizeof tmp) && tt_poke(out_ht, ht);
    if (!ok) {
        bool own_dir = false, own_ht = false;
        {
            tt::ScopedFastWrLock l(sh.rw);
            auto it = sh.map.find(ht);
            if (it != sh.map.end() && it->second.dir == buckets) {
                own_dir = true;
                own_ht = it->second.own_ht;
                sh.map.erase(it);
            }
        }
        if (!owned && own_dir) (void)tt_poke_zero(ht, sizeof(HT_TABLE_));
        if (own_dir) tt_heap_free(buckets);
        if (own_ht) tt_heap_free(ht);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlCreateHashTable(HT_TABLE_ **out_ht, ULONG shift, ULONG flags)
{
    return tt_RtlCreateHashTableEx(out_ht, 128u, shift, flags);
}

static WINAPI void tt_RtlDeleteHashTable(HT_TABLE_ *ht)
{
    if (!ht) return;
    HT_TABLE_ t = {};
    if (!tt_peek_copy(&t, ht, sizeof t)) return;
    void *free_dir = nullptr;
    bool clear_dir = false, own_ht = false;
    HtShard &sh = g_ht_shards[ht_shard_idx(ht)];
    {
        tt::ScopedFastWrLock l(sh.rw);
        auto it = sh.map.find(ht);
        if (it != sh.map.end()) {
            if (t.Directory == it->second.dir) {
                free_dir = it->second.dir;
                clear_dir = true;
            }
            own_ht = it->second.own_ht && (t.Flags & 1u);
            if (clear_dir || own_ht) {
                if (!free_dir) free_dir = it->second.dir;
                sh.map.erase(it);
            }
        }
    }
    if (clear_dir) {
        void *nil = nullptr;
        (void)tt_poke(&ht->Directory, nil);
    }
    if (free_dir) tt_heap_free(free_dir);
    if (own_ht) tt_heap_free(ht);
}

static WINAPI TT_NOSP BOOLEAN tt_RtlInsertEntryHashTable(HT_TABLE_ *ht, HT_ENTRY_ *entry, ULONG_PTR sig, HT_CONTEXT_ *ctx)
{
    if (!ht || !entry) return FALSE;
    HT_TABLE_ t = {};
    if (!tt_peek_copy(&t, ht, sizeof t) || !ht_valid(t)) return FALSE;
    HT_CONTEXT_ c = {};
    bool has_ctx = false;
    if (ctx) {
        if (!tt_peek_copy(&c, ctx, sizeof c)) return FALSE;
        has_ctx = true;
    }
    LIST_ENTRY_ *head = (has_ctx && c.ChainHead) ? c.ChainHead : ht_bucket(t, ht_idx(t, sig));
    LIST_ENTRY_ head_le = {};
    if (!ht_peek_le(head, &head_le) || !head_le.Blink) return FALSE;
    if (!tt_mem_writable(ht, sizeof(*ht)) ||
        !tt_mem_writable(entry, sizeof(*entry)) ||
        !tt_mem_writable(head, sizeof(*head)) ||
        !tt_mem_writable(head_le.Blink, sizeof(*head_le.Blink)))
        return FALSE;
    bool was_empty = (head_le.Flink == head);
    if (!tt_poke_copy(&entry->Signature, &sig, sizeof sig)) return FALSE;
    if (!ht_list_insert_before(head, &entry->Linkage)) return FALSE;
    t.NumEntries++;
    if (was_empty) t.NonEmptyBuckets++;
    (void)tt_poke(&ht->NumEntries, t.NumEntries);
    if (was_empty) (void)tt_poke(&ht->NonEmptyBuckets, t.NonEmptyBuckets);
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlRemoveEntryHashTable(HT_TABLE_ *ht, HT_ENTRY_ *entry, HT_CONTEXT_ *ctx)
{
    (void)ctx;
    if (!ht || !entry) return FALSE;
    HT_TABLE_ t = {};
    if (!tt_peek_copy(&t, ht, sizeof t) || !tt_mem_writable(ht, sizeof(*ht))) return FALSE;
    LIST_ENTRY_ *prev = nullptr, *next = nullptr;
    if (!ht_list_remove(&entry->Linkage, &prev, &next)) return FALSE;
    if (t.NumEntries) {
        t.NumEntries--;
        (void)tt_poke(&ht->NumEntries, t.NumEntries);
    }
    if (prev == next && t.NonEmptyBuckets) {
        t.NonEmptyBuckets--;
        (void)tt_poke(&ht->NonEmptyBuckets, t.NonEmptyBuckets);
    }
    return TRUE;
}

static WINAPI TT_NOSP HT_ENTRY_ *tt_RtlLookupEntryHashTable(HT_TABLE_ *ht, ULONG_PTR sig, HT_CONTEXT_ *ctx)
{
    HT_TABLE_ t;
    if (!ht || !tt_peek_copy(&t, ht, sizeof t) || !ht_valid(t)) return nullptr;
    LIST_ENTRY_ *head = ht_bucket(t, ht_idx(t, sig));
    LIST_ENTRY_ head_le;
    if (!ht_peek_le(head, &head_le)) return nullptr;
    if (ctx) {
        HT_CONTEXT_ c = { head, head, sig };
        if (!tt_poke_copy(ctx, &c, sizeof c)) return nullptr;
    }
    LIST_ENTRY_ *p = head_le.Flink;
    LIST_ENTRY_ *hare = p;
    while (p && p != head) {
        HT_ENTRY_ e;
        if (!tt_peek_copy(&e, p, sizeof e)) return nullptr;
        if (e.Signature == sig) {
            if (ctx) {
                HT_CONTEXT_ c = { head, e.Linkage.Blink, sig };
                if (!tt_poke_copy(ctx, &c, sizeof c)) return nullptr;
            }
            return (HT_ENTRY_ *)p;
        }
        p = e.Linkage.Flink;
        hare = ht_advance_hare(hare, head);
        if (p && p == hare) return nullptr;
    }
    return nullptr;
}

static WINAPI TT_NOSP HT_ENTRY_ *tt_RtlGetNextEntryHashTable(HT_TABLE_ *ht, HT_CONTEXT_ *ctx)
{
    if (!ht || !ctx) return nullptr;
    HT_TABLE_ t;
    HT_CONTEXT_ c;
    if (!tt_peek_copy(&t, ht, sizeof t) || !tt_peek_copy(&c, ctx, sizeof c) || !c.ChainHead || !c.PrevLinkage)
        return nullptr;
    LIST_ENTRY_ prev_le;
    if (!ht_peek_le(c.PrevLinkage, &prev_le)) return nullptr;
    LIST_ENTRY_ *start = prev_le.Flink;
    if (!start || start == c.ChainHead) return nullptr;
    LIST_ENTRY_ start_le;
    if (!ht_peek_le(start, &start_le)) return nullptr;
    LIST_ENTRY_ *p = start_le.Flink;
    LIST_ENTRY_ *hare = p;
    while (p && p != c.ChainHead) {
        HT_ENTRY_ e;
        if (!tt_peek_copy(&e, p, sizeof e)) return nullptr;
        if (e.Signature == c.Signature) {
            if (!tt_poke(&ctx->PrevLinkage, e.Linkage.Blink)) return nullptr;
            return (HT_ENTRY_ *)p;
        }
        p = e.Linkage.Flink;
        hare = ht_advance_hare(hare, c.ChainHead);
        if (p && p == hare) return nullptr;
    }
    return nullptr;
}

static WINAPI BOOLEAN tt_RtlExpandHashTable(HT_TABLE_ *ht)
{
    if (!ht || !tt_mem_writable(ht, sizeof(*ht))) return FALSE;
    HT_TABLE_ t = {};
    if (!tt_peek_copy(&t, ht, sizeof t) || !ht_valid(t) || t.NumEnumerators) return FALSE;
    LIST_ENTRY_ *ob = (LIST_ENTRY_ *)t.Directory;
    ULONG old_sz = t.TableSize;
    if (old_sz == 0 || (old_sz & (old_sz - 1u)) != 0 || old_sz >= 0x80000000u) return FALSE;
    ULONG new_sz = old_sz << 1;
    size_t new_bytes = 0;
    if (__builtin_mul_overflow((size_t)new_sz, sizeof(LIST_ENTRY_), &new_bytes) ||
        !tt::can_alloc_hw(new_bytes))
        return FALSE;
    HtShard &sh = g_ht_shards[ht_shard_idx(ht)];
    {
        tt::ScopedFastRdLock l(sh.rw);
        auto it = sh.map.find(ht);
        if (it == sh.map.end() || it->second.dir != ob || it->second.sz != old_sz) return FALSE;
    }
    /* Validate all chains in-place (zero node snapshot allocation) before allocating or mutating links. */
    size_t total_nodes = 0;
    for (ULONG i = 0; i < old_sz; i++) {
        LIST_ENTRY_ *head = &ob[i];
        LIST_ENTRY_ b_le = {};
        if (!ht_peek_le(head, &b_le)) return FALSE;
        LIST_ENTRY_ *prev = head;
        LIST_ENTRY_ *p = b_le.Flink;
        LIST_ENTRY_ *hare = p;
        while (p != head) {
            if (!p) return FALSE;
            HT_ENTRY_ e = {};
            if (!tt_peek_copy(&e, p, sizeof e)) return FALSE;
            if (e.Linkage.Blink != prev || !tt_mem_writable(p, sizeof(LIST_ENTRY_))) return FALSE;
            total_nodes++;
            prev = p;
            p = e.Linkage.Flink;
            hare = ht_advance_hare(hare, head);
            if (p && p == hare) return FALSE;
        }
        if (b_le.Blink != prev) return FALSE;
    }
    LIST_ENTRY_ *nb = (LIST_ENTRY_ *)tt_heap_alloc(new_bytes, true);
    if (!nb) return FALSE;
    for (ULONG i = 0; i < new_sz; i++) { nb[i].Flink = &nb[i]; nb[i].Blink = &nb[i]; }
    auto in_nb = [nb, new_bytes](const void *ptr) -> bool {
        uintptr_t a = (uintptr_t)ptr, lo = (uintptr_t)nb;
        return a >= lo && a - lo < new_bytes;
    };
    HT_TABLE_ nt = t;
    nt.Directory = nb;
    nt.TableSize = new_sz;
    nt.DivisorMask = new_sz - 1u;
    nt.NonEmptyBuckets = 0;
    bool relink_ok = true;
    ULONG fail_bucket = old_sz;
    LIST_ENTRY_ *fail_cur = nullptr;
    LIST_ENTRY_ *fail_next = nullptr;
    bool fail_cur_needs_insert = false;
    size_t moved = 0;
    for (ULONG i = 0; i < old_sz && relink_ok; i++) {
        LIST_ENTRY_ *ohead = &ob[i];
        LIST_ENTRY_ b_le = {};
        if (!ht_peek_le(ohead, &b_le)) { relink_ok = false; fail_bucket = i; break; }
        LIST_ENTRY_ *prev = ohead;
        LIST_ENTRY_ *p = b_le.Flink;
        while (p != ohead) {
            if (!p || in_nb(p) || moved >= total_nodes) {
                relink_ok = false; fail_bucket = i; break;
            }
            HT_ENTRY_ e = {};
            if (!tt_peek_copy(&e, p, sizeof e) || e.Linkage.Blink != prev) {
                relink_ok = false; fail_bucket = i; break;
            }
            LIST_ENTRY_ *next = e.Linkage.Flink;
            LIST_ENTRY_ *head = ht_bucket(nt, ht_idx(nt, e.Signature));
            LIST_ENTRY_ hle = {};
            if (!ht_peek_le(head, &hle)) {
                relink_ok = false; fail_bucket = i; fail_cur = p; fail_next = next; fail_cur_needs_insert = true; break;
            }
            if (hle.Flink == head) nt.NonEmptyBuckets++;
            if (!ht_list_insert_before(head, p)) {
                relink_ok = false; fail_bucket = i; fail_cur = p; fail_next = next; fail_cur_needs_insert = true; break;
            }
            moved++;
            prev = p;
            p = next;
        }
    }
    if (!relink_ok || !tt_poke_copy(ht, &nt, sizeof nt)) {
        /* Fault-safe bounded restore of old bucket chains from nb (+ any unmoved suffix of fail_bucket). */
        ULONG reset_lim = relink_ok ? old_sz : fail_bucket + 1u;
        for (ULONG i = 0; i < reset_lim; i++) {
            LIST_ENTRY_ self = { &ob[i], &ob[i] };
            (void)tt_poke_copy(&ob[i], &self, sizeof self);
        }
        size_t restored_nb = 0;
        for (ULONG i = 0; i < new_sz && restored_nb < moved; i++) {
            LIST_ENTRY_ *nhead = &nb[i];
            LIST_ENTRY_ *q = nhead->Flink;
            while (q && q != nhead && restored_nb < moved) {
                if (in_nb(q)) break;
                if (q == fail_cur) fail_cur_needs_insert = false;
                HT_ENTRY_ e = {};
                if (!tt_peek_copy(&e, q, sizeof e)) break;
                LIST_ENTRY_ *qnext = e.Linkage.Flink;
                (void)ht_list_insert_before(&ob[ht_idx(t, e.Signature)], q);
                restored_nb++;
                q = qnext;
            }
        }
        if (!relink_ok && fail_bucket < old_sz) {
            LIST_ENTRY_ *ohead = &ob[fail_bucket];
            LIST_ENTRY_ *prev = fail_cur;
            if (fail_cur_needs_insert && fail_cur && !in_nb(fail_cur))
                (void)ht_list_insert_before(ohead, fail_cur);
            LIST_ENTRY_ *q = fail_next;
            for (size_t steps = 0; q && q != ohead && steps < total_nodes; steps++) {
                if (in_nb(q)) break;
                HT_ENTRY_ e = {};
                if (!tt_peek_copy(&e, q, sizeof e) || e.Linkage.Blink != prev) break;
                LIST_ENTRY_ *qnext = e.Linkage.Flink;
                (void)ht_list_insert_before(ohead, q);
                prev = q;
                q = qnext;
            }
        }
        tt_heap_free(nb);
        return FALSE;
    }
    bool swapped = false;
    {
        tt::ScopedFastWrLock l(sh.rw);
        auto it = sh.map.find(ht);
        if (it != sh.map.end() && it->second.dir == ob && it->second.sz == old_sz) {
            it->second.dir = nb;
            it->second.sz = new_sz;
            swapped = true;
        }
    }
    if (!swapped) {
        tt_heap_free(nb);
        return FALSE;
    }
    tt_heap_free(ob);
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlContractHashTable(HT_TABLE_ *ht)
{
    HT_TABLE_ t = {};
    if (!ht || !tt_peek_copy(&t, ht, sizeof t) || !t.Directory || t.NumEnumerators || t.TableSize <= 128u) return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlInitEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{
    if (!ht || !en) return FALSE;
    HT_TABLE_ t = {};
    if (!tt_peek_copy(&t, ht, sizeof t) || !ht_valid(t)) return FALSE;
    if (!tt_mem_writable(ht, sizeof(*ht)) || !tt_mem_writable(en, sizeof(*en))) return FALSE;
    LIST_ENTRY_ *head = ht_bucket(t, 0);
    LIST_ENTRY_ head_le = {};
    if (!ht_peek_le(head, &head_le)) return FALSE;
    HT_ENUM_ e = {};
    e.BucketIndex = 0;
    e.ChainHead = head;
    e.HashEntry.Linkage.Flink = head_le.Flink;
    if (!tt_poke_copy(en, &e, sizeof e)) return FALSE;
    ULONG nenum = t.NumEnumerators + 1u;
    if (!tt_poke(&ht->NumEnumerators, nenum)) return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP HT_ENTRY_ *tt_RtlEnumerateEntryHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{
    if (!ht || !en) return nullptr;
    HT_TABLE_ t = {};
    HT_ENUM_ e = {};
    if (!tt_peek_copy(&t, ht, sizeof t) || !ht_valid(t) || !tt_peek_copy(&e, en, sizeof e)) return nullptr;
    while (e.BucketIndex < t.TableSize) {
        LIST_ENTRY_ *cur = e.HashEntry.Linkage.Flink;
        if (cur && cur != e.ChainHead) {
            LIST_ENTRY_ cur_le = {};
            if (!ht_peek_le(cur, &cur_le)) return nullptr;
            e.HashEntry.Linkage.Flink = cur_le.Flink;
            if (!tt_poke_copy(en, &e, sizeof e)) return nullptr;
            return (HT_ENTRY_ *)cur;
        }
        e.BucketIndex++;
        if (e.BucketIndex < t.TableSize) {
            e.ChainHead = ht_bucket(t, e.BucketIndex);
            LIST_ENTRY_ head_le = {};
            if (!ht_peek_le(e.ChainHead, &head_le)) return nullptr;
            e.HashEntry.Linkage.Flink = head_le.Flink;
        }
    }
    (void)tt_poke_copy(en, &e, sizeof e);
    return nullptr;
}

static WINAPI TT_NOSP void tt_RtlEndEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{
    if (ht) {
        ULONG n = 0;
        if (tt_peek_copy(&n, &ht->NumEnumerators, sizeof n) && n) {
            n--;
            (void)tt_poke(&ht->NumEnumerators, n);
        }
    }
    if (en) (void)tt_poke_zero(en, sizeof *en);
}

static WINAPI TT_NOSP BOOLEAN tt_RtlInitStrongEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ return tt_RtlInitEnumerationHashTable(ht, en); }
static WINAPI TT_NOSP HT_ENTRY_ *tt_RtlStronglyEnumerateEntryHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ return tt_RtlEnumerateEntryHashTable(ht, en); }
static WINAPI TT_NOSP void tt_RtlEndStrongEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ tt_RtlEndEnumerationHashTable(ht, en); }
static WINAPI TT_NOSP BOOLEAN tt_RtlInitWeakEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ return tt_RtlInitEnumerationHashTable(ht, en); }
static WINAPI TT_NOSP HT_ENTRY_ *tt_RtlWeaklyEnumerateEntryHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ return tt_RtlEnumerateEntryHashTable(ht, en); }
static WINAPI TT_NOSP void tt_RtlEndWeakEnumerationHashTable(HT_TABLE_ *ht, HT_ENUM_ *en)
{ tt_RtlEndEnumerationHashTable(ht, en); }

/* ================================================================== AVL Tree (2) */

namespace {

struct AVL_NODE_ {
    AVL_NODE_ *Children[2];
    ULONG_PTR ParentValue;
};
struct AVL_TREE_ {
    AVL_NODE_ *Root;
};
inline AVL_NODE_ *avl_parent(const AVL_NODE_ *n) { return (AVL_NODE_ *)(n->ParentValue & ~(ULONG_PTR)3u); }
inline void avl_set_parent(AVL_NODE_ *n, AVL_NODE_ *p) { n->ParentValue = ((ULONG_PTR)p & ~(ULONG_PTR)3u) | (n->ParentValue & 3u); }
inline int avl_bal(const AVL_NODE_ *n)
{
    ULONG_PTR b = n->ParentValue & 3u;
    return b == 1u ? 1 : (b == 3u ? -1 : 0);
}
inline void avl_set_bal(AVL_NODE_ *n, int b)
{
    n->ParentValue = (n->ParentValue & ~(ULONG_PTR)3u) | ((ULONG_PTR)b & 3u);
}
inline void avl_set_parent_bal(AVL_NODE_ *n, AVL_NODE_ *p, int b)
{
    n->ParentValue = ((ULONG_PTR)p & ~(ULONG_PTR)3u) | ((ULONG_PTR)b & 3u);
}
/* dir == 0: rotate left (pull right child up); dir == 1: rotate right (pull left child up) */
AVL_NODE_ *avl_rotate(AVL_TREE_ *tree, AVL_NODE_ *x, int dir)
{
    AVL_NODE_ *y = x->Children[1 - dir];
    AVL_NODE_ *p = avl_parent(x);
    AVL_NODE_ *b = y->Children[dir];
    x->Children[1 - dir] = b;
    if (b) avl_set_parent(b, x);
    y->Children[dir] = x;
    avl_set_parent(x, y);
    avl_set_parent(y, p);
    if (!p) tree->Root = y;
    else p->Children[p->Children[1] == x ? 1 : 0] = y;
    return y;
}

} // namespace

static WINAPI void tt_RtlAvlInsertNodeEx(AVL_TREE_ *tree, AVL_NODE_ *parent, BOOLEAN right, AVL_NODE_ *node)
{
    if (!tree || !node) return;
    node->Children[0] = nullptr;
    node->Children[1] = nullptr;
    avl_set_parent_bal(node, parent, 0);
    if (!parent) {
        tree->Root = node;
        return;
    }
    parent->Children[right ? 1 : 0] = node;
    for (AVL_NODE_ *cur = node, *p = parent; p; cur = p, p = avl_parent(p)) {
        int side = (p->Children[1] == cur) ? 1 : -1;
        int pb = avl_bal(p) + side;
        if (pb == 0) {
            avl_set_bal(p, 0);
            break;
        }
        if (pb == 1 || pb == -1) {
            avl_set_bal(p, pb);
            continue;
        }
        int h = (side > 0) ? 1 : 0;
        AVL_NODE_ *c = p->Children[h];
        int cb = avl_bal(c);
        if (cb == side) {
            avl_rotate(tree, p, 1 - h);
            avl_set_bal(p, 0);
            avl_set_bal(c, 0);
        } else {
            AVL_NODE_ *g = c->Children[1 - h];
            int gb = avl_bal(g);
            avl_rotate(tree, c, h);
            avl_rotate(tree, p, 1 - h);
            avl_set_bal(p, (gb == side) ? -side : 0);
            avl_set_bal(c, (gb == -side) ? side : 0);
            avl_set_bal(g, 0);
        }
        break;
    }
}

static WINAPI void tt_RtlAvlRemoveNode(AVL_TREE_ *tree, AVL_NODE_ *node)
{
    if (!tree || !node) return;
    auto transplant = [&](AVL_NODE_ *u, AVL_NODE_ *v) {
        AVL_NODE_ *p = avl_parent(u);
        if (!p) tree->Root = v;
        else if (p->Children[0] == u) p->Children[0] = v;
        else p->Children[1] = v;
        if (v) avl_set_parent(v, p);
    };
    AVL_NODE_ *rebal_p = nullptr;
    int shrunk = 0;
    if (node->Children[0] && node->Children[1]) {
        AVL_NODE_ *y = node->Children[1];
        while (y->Children[0]) y = y->Children[0];
        int node_bal = avl_bal(node);
        if (avl_parent(y) == node) {
            y->Children[0] = node->Children[0];
            avl_set_parent(y->Children[0], y);
            transplant(node, y);
            avl_set_bal(y, node_bal);
            rebal_p = y;
            shrunk = 1;
        } else {
            AVL_NODE_ *yp = avl_parent(y);
            AVL_NODE_ *yr = y->Children[1];
            yp->Children[0] = yr;
            if (yr) avl_set_parent(yr, yp);
            y->Children[0] = node->Children[0];
            avl_set_parent(y->Children[0], y);
            y->Children[1] = node->Children[1];
            avl_set_parent(y->Children[1], y);
            transplant(node, y);
            avl_set_bal(y, node_bal);
            rebal_p = yp;
            shrunk = -1;
        }
    } else {
        AVL_NODE_ *child = node->Children[0] ? node->Children[0] : node->Children[1];
        rebal_p = avl_parent(node);
        shrunk = rebal_p ? (rebal_p->Children[1] == node ? 1 : -1) : 0;
        transplant(node, child);
    }
    node->Children[0] = node->Children[1] = nullptr;
    node->ParentValue = 0;

    for (AVL_NODE_ *p = rebal_p; p; ) {
        AVL_NODE_ *next_p = avl_parent(p);
        int next_shrunk = next_p ? (next_p->Children[1] == p ? 1 : -1) : 0;
        int side = -shrunk;
        int pb = avl_bal(p) + side;
        if (pb == 1 || pb == -1) {
            avl_set_bal(p, pb);
            break;
        }
        if (pb == 0) {
            avl_set_bal(p, 0);
            p = next_p;
            shrunk = next_shrunk;
            continue;
        }
        int h = (side > 0) ? 1 : 0;
        AVL_NODE_ *c = p->Children[h];
        int cb = avl_bal(c);
        if (cb == 0) {
            avl_rotate(tree, p, 1 - h);
            avl_set_bal(p, side);
            avl_set_bal(c, -side);
            break;
        } else if (cb == side) {
            avl_rotate(tree, p, 1 - h);
            avl_set_bal(p, 0);
            avl_set_bal(c, 0);
        } else {
            AVL_NODE_ *g = c->Children[1 - h];
            int gb = avl_bal(g);
            avl_rotate(tree, c, h);
            avl_rotate(tree, p, 1 - h);
            avl_set_bal(p, (gb == side) ? -side : 0);
            avl_set_bal(c, (gb == -side) ? side : 0);
            avl_set_bal(g, 0);
        }
        p = next_p;
        shrunk = next_shrunk;
    }
}

/* ================================================================== CRC / DecompressEx / Mem / Udiv128 (6) */

static WINAPI ULONG tt_RtlCrc32(const void *data, SIZE_T len, ULONG init)
{
    return tt_crc32_update(init, data, len);
}

static WINAPI ULONG64 tt_RtlCrc64(const void *data, SIZE_T len, ULONG64 init)
{
    if (!data || !len) return init;
    ULONG64 crc = ~init;
    const uint8_t *p = (const uint8_t *)data;
    for (SIZE_T i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xC96C5795D7870F42ULL & (0ULL - (crc & 1ULL)));
    }
    return ~crc;
}

static WINAPI BOOLEAN tt_RtlIsZeroMemory(const void *buf, SIZE_T len)
{
    if (!buf) return len == 0 ? TRUE : FALSE;
    const uint8_t *p = (const uint8_t *)buf;
    for (SIZE_T i = 0; i < len; i++) if (p[i]) return FALSE;
    return TRUE;
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
/* Windows catches only an in-page error of a mapped file here: a bad pointer raises the fault of the copy
 * (Win11 26100: STATUS_ACCESS_VIOLATION; the caller's SEH sees it) */
static WINAPI NTSTATUS tt_RtlCopyMappedMemory(void *dst, const void *src, SIZE_T len)
{
    NTSTATUS pst = 0;
    if (len == 0) return ST_SUCCESS;
    bool rd = tt_probe_read_range(src, len, &pst);
    if (!rd || !tt_probe_write_range(dst, len, &pst)) {
        ULONG_PTR info[2] = { rd ? 1u : 0u, (ULONG_PTR)(rd ? dst : src) };
        tt_RaiseException((DWORD)pst, 0, 2, info);   /* (a guard page: STATUS_GUARD_PAGE_VIOLATION) */
        return pst;
    }
    memcpy(dst, src, len);
    return ST_SUCCESS;
}

static WINAPI ULONG64 tt_RtlUdiv128(ULONG64 high, ULONG64 low, ULONG64 divisor, ULONG64 *rem_out)
{
    if (divisor == 0) {
        tt_RaiseException(0xC0000094u /* STATUS_INTEGER_DIVIDE_BY_ZERO */, 0, 0, nullptr);
        return 0;
    }
    if (high >= divisor) {
        tt_RaiseException(0xC0000095u /* STATUS_INTEGER_OVERFLOW */, 0, 0, nullptr);
        return 0;
    }
    ULONG64 q = 0, r = high;
    for (int i = 63; i >= 0; i--) {
        int carry = (int)(r >> 63);
        r = (r << 1) | ((low >> i) & 1ULL);
        if (carry || r >= divisor) {
            r -= divisor;
            q |= (1ULL << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

/* ================================================================== Ethernet (4) */

static WINAPI char *tt_RtlEthernetAddressToStringA(const BYTE *addr, char *s)
{
    if (!addr || !s) return s;
    static const char H[] = "0123456789ABCDEF";
    char *p = s;
    for (int i = 0; i < 6; i++) {
        if (i) *p++ = '-';
        *p++ = H[addr[i] >> 4];
        *p++ = H[addr[i] & 0xF];
    }
    *p = '\0';
    return p;
}

static WINAPI TT_NOSP WCHAR *tt_RtlEthernetAddressToStringW(const BYTE *addr, WCHAR *s)
{
    if (!addr || !s) return s;
    char tmp[24];
    tt_RtlEthernetAddressToStringA(addr, tmp);
    for (int i = 0; i < 18; i++) s[i] = (WCHAR)(unsigned char)tmp[i];
    return s + 17;
}

static inline bool eth_peek_a(const char *p, char *ch)
{
    if ((uintptr_t)p > tt_probe_user_max()) return false;
    uint8_t b = 0;
    if (!tt_peek_u8(p, &b)) return false;
    *ch = (char)b;
    return true;
}

static inline bool eth_peek_w(const WCHAR *p, WCHAR *ch)
{
    uintptr_t umax = tt_probe_user_max();
    if ((uintptr_t)p > umax || umax - (uintptr_t)p < sizeof(WCHAR) - 1) return false;
    uint16_t w = 0;
    if (!tt_peek_u16(p, &w)) return false;
    *ch = (WCHAR)w;
    return true;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlEthernetStringToAddressA(const char *s, const char **term, BYTE *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (term && !tt_probe_write_range(term, sizeof *term, &pst)) return pst;
    if (!tt_probe_write_range(addr, 6, &pst)) return pst;
    const char *p = s;
    BYTE out[6] = {};
    char sep = 0;
    for (int i = 0; i < 6; i++) {
        char c0 = 0, c1 = 0;
        if (!eth_peek_a(p, &c0)) return ST_ACCESS_VIOLATION;
        int h1 = tt_hex_val((unsigned char)c0);
        int h2 = -1;
        if (h1 >= 0) {
            if (!eth_peek_a(p + 1, &c1)) return ST_ACCESS_VIOLATION;
            h2 = tt_hex_val((unsigned char)c1);
        }
        if (h1 < 0 || h2 < 0) {
            if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
            return ST_INVALID_PARAMETER;
        }
        out[i] = (BYTE)((h1 << 4) | h2);
        p += 2;
        if (i < 5) {
            char cs = 0;
            if (!eth_peek_a(p, &cs)) return ST_ACCESS_VIOLATION;
            if (cs != '-' && cs != ':') {
                if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
                return ST_INVALID_PARAMETER;
            }
            if (!sep) sep = cs;
            else if (cs != sep) {
                if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
                return ST_INVALID_PARAMETER;
            }
            p++;
        }
    }
    if (!tt_poke_copy(addr, out, 6)) return ST_ACCESS_VIOLATION;
    if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlEthernetStringToAddressW(const WCHAR *s, const WCHAR **term, BYTE *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (term && !tt_probe_write_range(term, sizeof *term, &pst)) return pst;
    if (!tt_probe_write_range(addr, 6, &pst)) return pst;
    const WCHAR *p = s;
    BYTE out[6] = {};
    WCHAR sep = 0;
    for (int i = 0; i < 6; i++) {
        WCHAR c0 = 0, c1 = 0;
        if (!eth_peek_w(p, &c0)) return ST_ACCESS_VIOLATION;
        int h1 = tt_hex_val(c0);
        int h2 = -1;
        if (h1 >= 0) {
            if (!eth_peek_w(p + 1, &c1)) return ST_ACCESS_VIOLATION;
            h2 = tt_hex_val(c1);
        }
        if (h1 < 0 || h2 < 0) {
            if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
            return ST_INVALID_PARAMETER;
        }
        out[i] = (BYTE)((h1 << 4) | h2);
        p += 2;
        if (i < 5) {
            WCHAR cs = 0;
            if (!eth_peek_w(p, &cs)) return ST_ACCESS_VIOLATION;
            if (cs != u'-' && cs != u':') {
                if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
                return ST_INVALID_PARAMETER;
            }
            if (!sep) sep = cs;
            else if (cs != sep) {
                if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
                return ST_INVALID_PARAMETER;
            }
            p++;
        }
    }
    if (!tt_poke_copy(addr, out, 6)) return ST_ACCESS_VIOLATION;
    if (term && !tt_poke_copy(term, &p, sizeof p)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* ================================================================== Correlation Vector (4) */

namespace {
struct CORR_VEC_ {
    char Version;
    char Vector[129];
};

NTSTATUS validate_cv_local(const CORR_VEC_ &cv)
{
    if (cv.Version != 1 && cv.Version != 2) return ST_INVALID_PARAMETER;
    size_t max_len = (cv.Version == 1) ? 63u : 127u;
    size_t n = strnlen(cv.Vector, sizeof(cv.Vector));
    if (n == 0 || n > max_len || n >= sizeof(cv.Vector)) return ST_INVALID_PARAMETER;
    if (!strchr(cv.Vector, '.')) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}
} // namespace

static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeCorrelationVector(CORR_VEC_ *cv, int version, const void *guid)
{
    if (!cv || (version != 1 && version != 2)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(cv, sizeof *cv, &pst)) return pst;
    uint8_t bytes[16] = {};
    if (guid) {
        if (!tt_probe_read_range(guid, 16, &pst)) return pst;
        if (!tt_peek_copy(bytes, guid, 16)) return ST_ACCESS_VIOLATION;
    } else {
        static ULONG64 seq = 0x123456789ABCDEF0ULL;
        ULONG64 v = __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
        memcpy(bytes, &v, 8);
    }
    CORR_VEC_ local = {};
    local.Version = (char)version;
    int base_len = (version == 1) ? 16 : 22;
    for (int i = 0; i < base_len; i++) local.Vector[i] = TT_BASE64_TABLE[bytes[i & 15] & 63];
    local.Vector[base_len] = '.';
    local.Vector[base_len + 1] = '0';
    local.Vector[base_len + 2] = '\0';
    if (!tt_poke_copy(cv, &local, sizeof local)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlValidateCorrelationVector(const CORR_VEC_ *cv)
{
    if (!cv) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(cv, sizeof *cv, &pst)) return pst;
    CORR_VEC_ local = {};
    if (!tt_peek_copy(&local, cv, sizeof local)) return ST_ACCESS_VIOLATION;
    return validate_cv_local(local);
}

static WINAPI NTSTATUS tt_RtlIncrementCorrelationVector(CORR_VEC_ *cv)
{
    if (!cv) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(cv, sizeof *cv, &pst) || !tt_probe_write_range(cv, sizeof *cv, &pst)) return pst;
    CORR_VEC_ local = {};
    if (!tt_peek_copy(&local, cv, sizeof local)) return ST_ACCESS_VIOLATION;
    NTSTATUS st = validate_cv_local(local);
    if (st) return st;
    char *dot = strrchr(local.Vector, '.');
    if (!dot || !dot[1]) return ST_INVALID_PARAMETER;
    uint64_t v = 0;
    for (const char *q = dot + 1; *q; q++) {
        if (*q < '0' || *q > '9') return ST_INVALID_PARAMETER;
        uint64_t d = (uint64_t)(*q - '0');
        if (v > (UINT64_MAX - 1ULL - d) / 10ULL) return (NTSTATUS)0x80000005;
        v = v * 10ULL + d;
    }
    v += 1ULL;
    size_t max_len = (local.Version == 1) ? 63u : 127u;
    char num[32];
    int nlen = snprintf(num, sizeof num, "%llu", (unsigned long long)v);
    if (nlen <= 0 || (size_t)(dot + 1 - local.Vector) + (size_t)nlen > max_len) return (NTSTATUS)0x80000005;
    memcpy(dot + 1, num, (size_t)nlen + 1);
    if (!tt_poke_copy(cv, &local, sizeof local)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlExtendCorrelationVector(CORR_VEC_ *cv)
{
    if (!cv) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(cv, sizeof *cv, &pst) || !tt_probe_write_range(cv, sizeof *cv, &pst)) return pst;
    CORR_VEC_ local = {};
    if (!tt_peek_copy(&local, cv, sizeof local)) return ST_ACCESS_VIOLATION;
    NTSTATUS st = validate_cv_local(local);
    if (st) return st;
    size_t max_len = (local.Version == 1) ? 63u : 127u;
    size_t n = strlen(local.Vector);
    if (n + 2 > max_len) return (NTSTATUS)0x80000005;
    local.Vector[n] = '.';
    local.Vector[n + 1] = '0';
    local.Vector[n + 2] = '\0';
    if (!tt_poke_copy(cv, &local, sizeof local)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* ================================================================== Non-Volatile Memory (8) */

static WINAPI NTSTATUS tt_RtlGetNonVolatileToken(void *nv_buf, SIZE_T size, void **nv_token)
{
    NTSTATUS pst = 0;
    if (!nv_buf || !size || !nv_token) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(nv_token, sizeof *nv_token, &pst)) return pst;
    *nv_token = (void *)(uintptr_t)1;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFreeNonVolatileToken(void *nv_token)
{
    return nv_token ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlFlushNonVolatileMemory(void *nv_token, void *nv_buf, SIZE_T size, ULONG flags)
{
    (void)nv_buf; (void)size; (void)flags;
    if (!nv_token) return ST_INVALID_PARAMETER;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDrainNonVolatileFlush(void *nv_token)
{
    if (!nv_token) return ST_INVALID_PARAMETER;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlWriteNonVolatileMemory(void *nv_token, void *dst, const void *src, SIZE_T size, ULONG flags)
{
    if (!nv_token) return ST_INVALID_PARAMETER;
    if (size) {
        if (!dst || !src) return ST_INVALID_PARAMETER;
        memmove(dst, src, size);
    }
    if (!(flags & 1u)) __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFillNonVolatileMemory(void *nv_token, void *dst, SIZE_T size, BYTE val, ULONG flags)
{
    if (!nv_token) return ST_INVALID_PARAMETER;
    if (size) {
        if (!dst) return ST_INVALID_PARAMETER;
        memset(dst, val, size);
    }
    if (!(flags & 1u)) __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFlushNonVolatileMemoryRanges(void *nv_token, const void *ranges, SIZE_T num_ranges, ULONG flags)
{
    (void)ranges; (void)num_ranges; (void)flags;
    if (!nv_token) return ST_INVALID_PARAMETER;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ST_SUCCESS;
}

static WINAPI void tt_RtlFillMemoryNonTemporal(void *dst, SIZE_T len, BYTE val)
{
    if (dst && len) memset(dst, val, len);
}

/* ================================================================== MemoryBlockLookaside (8) & MemoryZone (7) */

namespace {

struct MemRefCount {
    std::atomic<uint32_t> n{1};
    MemRefCount() = default;
    MemRefCount(const MemRefCount &) : n(1) {}
    MemRefCount &operator=(const MemRefCount &) { return *this; }
};
template <class T> struct MemRefPtr {
    T *p = nullptr;
    MemRefPtr() = default;
    explicit MemRefPtr(T *raw) : p(raw) {}
    MemRefPtr(const MemRefPtr &o) : p(o.p) { if (p) p->refs.n.fetch_add(1, std::memory_order_relaxed); }
    MemRefPtr(MemRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~MemRefPtr() { reset(); }
    MemRefPtr &operator=(const MemRefPtr &o) noexcept { T *np = o.p; if (np) np->refs.n.fetch_add(1, std::memory_order_relaxed); reset(np); return *this; }
    MemRefPtr &operator=(MemRefPtr &&o) noexcept { if (this != &o) { T *np = o.p; o.p = nullptr; reset(np); } return *this; }
    void reset(T *raw = nullptr) noexcept { T *old = p; p = raw; if (old && old->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old; }
    T *get() const { return p; }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
};
struct MemLookasideObj {
    using BlockMap = std::unordered_map<void *, bool>;
    MemRefCount refs;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    SIZE_T block_size = 64;
    std::vector<BlockMap::value_type *> free_list; /* direct pointers into all_blocks nodes (0-lookup freelist pop) */
    BlockMap all_blocks; /* ptr -> currently free */
    ~MemLookasideObj() {
        for (auto &kv : all_blocks) tt_heap_free(kv.first);
        pthread_mutex_destroy(&mu);
    }
};
struct MemZoneObj {
    MemRefCount refs;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    SIZE_T seg_size = 4096;
    struct Seg { uint8_t *base; SIZE_T cap; SIZE_T used; };
    std::vector<Seg> segs;
    ~MemZoneObj() {
        for (auto &s : segs) tt_heap_free(s.base);
        pthread_mutex_destroy(&mu);
    }
};
constexpr size_t kMemShards = 64;
template <typename Obj>
struct alignas(64) MemHandleShard {
    tt::FastRwLock rw;
    std::unordered_map<uintptr_t, MemRefPtr<Obj>> map;
};
std::atomic<uintptr_t> g_mla_next{ 0x5A000002u };
MemHandleShard<MemLookasideObj> g_mla_shards[kMemShards];
std::atomic<uintptr_t> g_mzone_next{ 0x5B000002u };
MemHandleShard<MemZoneObj> g_mzone_shards[kMemShards];

inline size_t mem_shard_idx(uintptr_t id) { return (id >> 2) & (kMemShards - 1u); }

template <typename Obj>
inline MemRefPtr<Obj> mem_handle_get(MemHandleShard<Obj> (&shards)[kMemShards], void *h)
{
    uintptr_t id = (uintptr_t)h;
    if ((id & 3u) != 2u) return {};
    auto &sh = shards[mem_shard_idx(id)];
    tt::ScopedFastRdLock l(sh.rw);
    auto it = sh.map.find(id);
    return it != sh.map.end() ? it->second : MemRefPtr<Obj>{};
}

template <typename Obj>
inline uintptr_t mem_handle_insert(MemHandleShard<Obj> (&shards)[kMemShards], std::atomic<uintptr_t> &next, MemRefPtr<Obj> &&o)
{
    for (;;) {
        uintptr_t id = (next.fetch_add(4u, std::memory_order_relaxed) + 4u) | 2u;
        auto &sh = shards[mem_shard_idx(id)];
        tt::ScopedFastWrLock l(sh.rw);
        if (sh.map.find(id) != sh.map.end()) continue;
        if (!tt::try_hash_insert_probe(sh.map)) return 0;
        sh.map.emplace(id, std::move(o));
        return id;
    }
}

template <typename Obj>
inline MemRefPtr<Obj> mem_handle_take(MemHandleShard<Obj> (&shards)[kMemShards], void *h)
{
    MemRefPtr<Obj> o;
    uintptr_t id = (uintptr_t)h;
    if ((id & 3u) == 2u) {
        auto &sh = shards[mem_shard_idx(id)];
        tt::ScopedFastWrLock l(sh.rw);
        auto it = sh.map.find(id);
        if (it != sh.map.end()) { o = std::move(it->second); sh.map.erase(it); }
    }
    return o;
}

} // namespace

static WINAPI NTSTATUS tt_RtlCreateMemoryBlockLookaside(void **out, ULONG flags, ULONG init_size,
                                                         ULONG min_block, ULONG max_block)
{
    (void)flags; (void)init_size; (void)min_block;
    NTSTATUS pst = 0;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(out, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    MemRefPtr<MemLookasideObj> o(new (std::nothrow) MemLookasideObj());
    if (!o) return ST_INSUFFICIENT_RESOURCES;
    o->block_size = max_block ? (SIZE_T)max_block : 64u;
    uintptr_t id = mem_handle_insert(g_mla_shards, g_mla_next, std::move(o));
    if (!id) return ST_INSUFFICIENT_RESOURCES;
    void *val = (void *)id;
    if (!tt_poke_copy(out, &val, sizeof val)) {
        (void)mem_handle_take(g_mla_shards, val);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDestroyMemoryBlockLookaside(void *h)
{
    return mem_handle_take(g_mla_shards, h) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlAllocateMemoryBlockLookaside(void *h, ULONG size, void **block)
{
    NTSTATUS pst = 0;
    if (!block) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(block, sizeof *block, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(block, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    MemRefPtr<MemLookasideObj> o = mem_handle_get(g_mla_shards, h);
    if (!o) return ST_INVALID_PARAMETER;
    SIZE_T sz = std::max<SIZE_T>(size ? size : 1u, o->block_size);
    void *p = nullptr;
    bool from_free = false;
    if (sz <= o->block_size) {
        tt::SysvScopedLock l(o->mu);
        if (!o->free_list.empty()) {
            auto *ent = o->free_list.back();
            o->free_list.pop_back();
            p = ent->first;
            ent->second = false;
            from_free = true;
        }
    }
    if (!p) {
        p = tt_heap_alloc(sz, true);
        if (!p) return ST_INSUFFICIENT_RESOURCES;
        bool tracked = false;
        {
            tt::SysvScopedLock l(o->mu);
            if (tt::try_hash_insert_probe(o->all_blocks)) {
                o->all_blocks.emplace(p, false);
                tracked = true;
            }
        }
        if (!tracked) {
            tt_heap_free(p);
            return ST_INSUFFICIENT_RESOURCES;
        }
    }
    if (!tt_poke_copy(block, &p, sizeof p)) {
        bool do_free = false;
        {
            tt::SysvScopedLock l(o->mu);
            auto bit = o->all_blocks.find(p);
            if (bit != o->all_blocks.end() && !bit->second) {
                if (from_free && tt::try_vec_grow(o->free_list, o->free_list.size() + 1u)) {
                    bit->second = true;
                    o->free_list.push_back(&*bit);
                } else {
                    o->all_blocks.erase(bit);
                    do_free = true;
                }
            }
        }
        if (do_free) tt_heap_free(p);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFreeMemoryBlockLookaside(void *h, void *block)
{
    if (!block) return ST_INVALID_PARAMETER;
    MemRefPtr<MemLookasideObj> o = mem_handle_get(g_mla_shards, h);
    if (!o) return ST_INVALID_PARAMETER;
    bool free_now = false;
    {
        tt::SysvScopedLock l(o->mu);
        auto bit = o->all_blocks.find(block);
        if (bit == o->all_blocks.end() || bit->second) return ST_INVALID_PARAMETER;
        if (tt::try_vec_grow(o->free_list, o->free_list.size() + 1u)) {
            bit->second = true;
            o->free_list.push_back(&*bit);
        } else {
            o->all_blocks.erase(bit);
            free_now = true;
        }
    }
    if (free_now) tt_heap_free(block);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlExtendMemoryBlockLookaside(void *h, ULONG inc) { (void)inc; return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_RtlResetMemoryBlockLookaside(void *h)
{
    MemRefPtr<MemLookasideObj> o = mem_handle_get(g_mla_shards, h);
    if (!o) return ST_INVALID_PARAMETER;
    tt::SysvScopedLock l(o->mu);
    if (!tt::try_vec_grow(o->free_list, o->all_blocks.size())) return ST_INSUFFICIENT_RESOURCES;
    o->free_list.clear();
    for (auto &kv : o->all_blocks) {
        kv.second = true;
        o->free_list.push_back(&kv);
    }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlLockMemoryBlockLookaside(void *h) { return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_RtlUnlockMemoryBlockLookaside(void *h) { return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }

static WINAPI NTSTATUS tt_RtlCreateMemoryZone(void **out, SIZE_T init_size, ULONG flags)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(out, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    MemRefPtr<MemZoneObj> o(new (std::nothrow) MemZoneObj());
    if (!o) return ST_INSUFFICIENT_RESOURCES;
    o->seg_size = std::max<SIZE_T>(init_size, 4096u);
    uintptr_t id = mem_handle_insert(g_mzone_shards, g_mzone_next, std::move(o));
    if (!id) return ST_INSUFFICIENT_RESOURCES;
    void *val = (void *)id;
    if (!tt_poke_copy(out, &val, sizeof val)) {
        (void)mem_handle_take(g_mzone_shards, val);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDestroyMemoryZone(void *h)
{
    return mem_handle_take(g_mzone_shards, h) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlAllocateMemoryZone(void *h, SIZE_T size, void **block)
{
    NTSTATUS pst = 0;
    if (!block) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(block, sizeof *block, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(block, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    MemRefPtr<MemZoneObj> o = mem_handle_get(g_mzone_shards, h);
    if (!o) return ST_INVALID_PARAMETER;
    if (size > (SIZE_T)-1 - 15u) return ST_INSUFFICIENT_RESOURCES;
    SIZE_T need = (size + 15u) & ~(SIZE_T)15u;
    if (!need) need = 16u;
    void *p = nullptr;
    SIZE_T prev_used = 0;
    bool pushed_seg = false;
    {
        tt::SysvScopedLock l(o->mu);
        if (o->segs.empty() || o->segs.back().cap - o->segs.back().used < need) {
            if (!tt::try_vec_grow(o->segs, o->segs.size() + 1u)) return ST_INSUFFICIENT_RESOURCES;
            SIZE_T cap = std::max(o->seg_size, need);
            uint8_t *base = (uint8_t *)tt_heap_alloc(cap, true);
            if (!base) return ST_INSUFFICIENT_RESOURCES;
            o->segs.push_back({ base, cap, 0 });
            pushed_seg = true;
        }
        auto &seg = o->segs.back();
        prev_used = seg.used;
        p = seg.base + prev_used;
        seg.used += need;
    }
    if (!tt_poke_copy(block, &p, sizeof p)) {
        uint8_t *free_base = nullptr;
        {
            tt::SysvScopedLock l(o->mu);
            if (!o->segs.empty()) {
                auto &last = o->segs.back();
                if (pushed_seg && last.base == p && last.used == need) {
                    free_base = last.base;
                    o->segs.pop_back();
                } else if (!pushed_seg && last.base + prev_used == p && last.used == prev_used + need) {
                    last.used = prev_used;
                }
            }
        }
        if (free_base) tt_heap_free(free_base);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlExtendMemoryZone(void *h, SIZE_T inc) { (void)inc; return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_RtlResetMemoryZone(void *h)
{
    MemRefPtr<MemZoneObj> o = mem_handle_get(g_mzone_shards, h);
    if (!o) return ST_INVALID_PARAMETER;
    tt::SysvScopedLock l(o->mu);
    for (auto &s : o->segs) s.used = 0;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlLockMemoryZone(void *h) { return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_RtlUnlockMemoryZone(void *h) { return h ? ST_SUCCESS : ST_INVALID_PARAMETER; }

/* ================================================================== PointerMapping (3) & PropertyStore (3) */

namespace {
pthread_mutex_t g_pmap_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, void *> g_pmap;
pthread_mutex_t g_pstore_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ULONG, void *> g_pstore;
constexpr NTSTATUS ST_NOT_FOUND_R = (NTSTATUS)0xC0000225;
} // namespace

static WINAPI NTSTATUS tt_RtlCompareExchangePointerMapping(void *key, void *new_val, void *expected, void **old_val)
{
    NTSTATUS pst = 0;
    if (old_val && !tt_probe_write_range(old_val, sizeof *old_val, &pst)) return pst;
    pthread_mutex_lock(&g_pmap_mu);
    auto it = g_pmap.find((uintptr_t)key);
    void *prev = (it != g_pmap.end()) ? it->second : nullptr;
    if (prev == expected) {
        if (new_val) {
            if (it == g_pmap.end()) {
                if (!tt::try_hash_insert_probe(g_pmap)) {
                    pthread_mutex_unlock(&g_pmap_mu);
                    return ST_INSUFFICIENT_RESOURCES;
                }
                g_pmap.emplace((uintptr_t)key, new_val);
            } else {
                it->second = new_val;
            }
        } else if (it != g_pmap.end()) {
            g_pmap.erase(it);
        }
    }
    pthread_mutex_unlock(&g_pmap_mu);
    if (old_val && !tt_poke_copy(old_val, &prev, sizeof prev)) return ST_ACCESS_VIOLATION;
    return (prev == expected) ? ST_SUCCESS : ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS tt_RtlQueryPointerMapping(void *key, void **val)
{
    NTSTATUS pst = 0;
    if (!val) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(val, sizeof *val, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(val, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    void *out = nullptr;
    pthread_mutex_lock(&g_pmap_mu);
    auto it = g_pmap.find((uintptr_t)key);
    bool found = (it != g_pmap.end());
    if (found) out = it->second;
    pthread_mutex_unlock(&g_pmap_mu);
    if (found && !tt_poke_copy(val, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return found ? ST_SUCCESS : ST_NOT_FOUND_R;
}

static WINAPI NTSTATUS tt_RtlRemovePointerMapping(void *key, void **val)
{
    NTSTATUS pst = 0;
    if (val && !tt_probe_write_range(val, sizeof *val, &pst)) return pst;
    if (val) {
        void *nil = nullptr;
        if (!tt_poke_copy(val, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    }
    void *out = nullptr;
    pthread_mutex_lock(&g_pmap_mu);
    auto it = g_pmap.find((uintptr_t)key);
    bool found = (it != g_pmap.end());
    if (found) {
        out = it->second;
        g_pmap.erase(it);
    }
    pthread_mutex_unlock(&g_pmap_mu);
    if (found && val && !tt_poke_copy(val, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return found ? ST_SUCCESS : ST_NOT_FOUND_R;
}

static WINAPI NTSTATUS tt_RtlCompareExchangePropertyStore(const ULONG *key, void *new_val, void *expected, void **old_val)
{
    NTSTATUS pst = 0;
    if (!key) return ST_INVALID_PARAMETER;
    ULONG k = 0;
    if (!tt_probe_read_val(key, &k, &pst)) return pst;
    if (old_val && !tt_probe_write_range(old_val, sizeof *old_val, &pst)) return pst;
    pthread_mutex_lock(&g_pstore_mu);
    auto it = g_pstore.find(k);
    void *prev = (it != g_pstore.end()) ? it->second : nullptr;
    if (prev == expected) {
        if (new_val) {
            if (it == g_pstore.end()) {
                if (!tt::try_hash_insert_probe(g_pstore)) {
                    pthread_mutex_unlock(&g_pstore_mu);
                    return ST_INSUFFICIENT_RESOURCES;
                }
                g_pstore.emplace(k, new_val);
            } else {
                it->second = new_val;
            }
        } else if (it != g_pstore.end()) {
            g_pstore.erase(it);
        }
    }
    pthread_mutex_unlock(&g_pstore_mu);
    if (old_val && !tt_poke_copy(old_val, &prev, sizeof prev)) return ST_ACCESS_VIOLATION;
    return (prev == expected) ? ST_SUCCESS : ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS tt_RtlQueryPropertyStore(const ULONG *key, void **val)
{
    NTSTATUS pst = 0;
    if (!key || !val) return ST_INVALID_PARAMETER;
    ULONG k = 0;
    if (!tt_probe_read_val(key, &k, &pst)) return pst;
    if (!tt_probe_write_range(val, sizeof *val, &pst)) return pst;
    void *nil = nullptr;
    if (!tt_poke_copy(val, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    void *out = nullptr;
    pthread_mutex_lock(&g_pstore_mu);
    auto it = g_pstore.find(k);
    bool found = (it != g_pstore.end());
    if (found) out = it->second;
    pthread_mutex_unlock(&g_pstore_mu);
    if (found && !tt_poke_copy(val, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return found ? ST_SUCCESS : ST_NOT_FOUND_R;
}

static WINAPI NTSTATUS tt_RtlRemovePropertyStore(const ULONG *key, void **val)
{
    NTSTATUS pst = 0;
    if (!key) return ST_INVALID_PARAMETER;
    ULONG k = 0;
    if (!tt_probe_read_val(key, &k, &pst)) return pst;
    if (val && !tt_probe_write_range(val, sizeof *val, &pst)) return pst;
    if (val) {
        void *nil = nullptr;
        if (!tt_poke_copy(val, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    }
    void *out = nullptr;
    pthread_mutex_lock(&g_pstore_mu);
    auto it = g_pstore.find(k);
    bool found = (it != g_pstore.end());
    if (found) {
        out = it->second;
        g_pstore.erase(it);
    }
    pthread_mutex_unlock(&g_pstore_mu);
    if (found && val && !tt_poke_copy(val, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return found ? ST_SUCCESS : ST_NOT_FOUND_R;
}

/* ================================================================== Cm / Io MemIoResource (5) */

namespace {
#pragma pack(push, 4)
struct CM_PART_RES_ {
    UCHAR Type;
    UCHAR ShareDisposition;
    USHORT Flags;
    ULONG64 Start;
    ULONG Length;
};
struct IO_RES_DESC_ {
    UCHAR Option;
    UCHAR Type;
    UCHAR ShareDisposition;
    UCHAR Spare1;
    USHORT Flags;
    USHORT Spare2;
    ULONG Length;
    ULONG Alignment;
    ULONG64 MinAddress;
    ULONG64 MaxAddress;
};
#pragma pack(pop)
} // namespace

static WINAPI ULONG64 tt_RtlCmDecodeMemIoResource(const CM_PART_RES_ *desc, ULONG64 *start)
{
    if (!desc) return 0;
    if (start) *start = desc->Start;
    if (desc->Type == 7 /* CmResourceTypeMemoryLarge */) {
        if (desc->Flags & 0x0200u) return (ULONG64)desc->Length << 8;
        if (desc->Flags & 0x0400u) return (ULONG64)desc->Length << 16;
        if (desc->Flags & 0x0800u) return (ULONG64)desc->Length << 32;
    }
    return desc->Length;
}

static WINAPI NTSTATUS tt_RtlCmEncodeMemIoResource(CM_PART_RES_ *desc, UCHAR type, ULONG64 len, ULONG64 start)
{
    if (!desc) return ST_INVALID_PARAMETER;
    if (type != 1 /* CmResourceTypePort */ && type != 3 /* CmResourceTypeMemory */ &&
        type != 7 /* CmResourceTypeMemoryLarge */)
        return ST_INVALID_PARAMETER;
    if (!tt_mem_writable(desc, sizeof *desc)) return (NTSTATUS)0xC0000005;
    USHORT new_flags = desc->Flags;
    ULONG new_len = 0;
    if (type == 7 /* CmResourceTypeMemoryLarge */) {
        new_flags &= ~(USHORT)0x0E00u;
        if ((len & 0xFFULL) == 0 && (len >> 8) <= 0xFFFFFFFFULL) {
            new_flags |= 0x0200u; new_len = (ULONG)(len >> 8);
        } else if ((len & 0xFFFFULL) == 0 && (len >> 16) <= 0xFFFFFFFFULL) {
            new_flags |= 0x0400u; new_len = (ULONG)(len >> 16);
        } else if ((len & 0xFFFFFFFFULL) == 0) {
            new_flags |= 0x0800u; new_len = (ULONG)(len >> 32);
        } else {
            return ST_UNSUCCESSFUL;
        }
    } else {
        if (len > 0xFFFFFFFFULL) return ST_UNSUCCESSFUL;
        new_len = (ULONG)len;
    }
    desc->Type = type;
    desc->Flags = new_flags;
    desc->Start = start;
    desc->Length = new_len;
    return ST_SUCCESS;
}

static WINAPI ULONG64 tt_RtlIoDecodeMemIoResource(const IO_RES_DESC_ *desc, ULONG64 *align, ULONG64 *min_a, ULONG64 *max_a)
{
    if (!desc) return 0;
    if (min_a) *min_a = desc->MinAddress;
    if (max_a) *max_a = desc->MaxAddress;
    ULONG shift = 0;
    if (desc->Type == 7) {
        if (desc->Flags & 0x0200u) shift = 8;
        else if (desc->Flags & 0x0400u) shift = 16;
        else if (desc->Flags & 0x0800u) shift = 32;
    }
    if (align) *align = (ULONG64)desc->Alignment << shift;
    return (ULONG64)desc->Length << shift;
}

static WINAPI NTSTATUS tt_RtlIoEncodeMemIoResource(IO_RES_DESC_ *desc, UCHAR type, ULONG64 len, ULONG64 align,
                                                   ULONG64 min_a, ULONG64 max_a)
{
    NTSTATUS pst = ST_SUCCESS;
    if (!desc) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(desc, sizeof(*desc), &pst)) return pst;
    if (type == 7 /* CmResourceTypeMemoryLarge */) {
        USHORT flag = 0;
        ULONG shift = 0;
        if ((len & 0xFFULL) == 0 && (align & 0xFFULL) == 0 &&
            (len >> 8) <= 0xFFFFFFFFULL && (align >> 8) <= 0xFFFFFFFFULL) {
            flag = 0x0200u; shift = 8;
        } else if ((len & 0xFFFFULL) == 0 && (align & 0xFFFFULL) == 0 &&
                   (len >> 16) <= 0xFFFFFFFFULL && (align >> 16) <= 0xFFFFFFFFULL) {
            flag = 0x0400u; shift = 16;
        } else if ((len & 0xFFFFFFFFULL) == 0 && (align & 0xFFFFFFFFULL) == 0) {
            flag = 0x0800u; shift = 32;
        } else {
            return ST_UNSUCCESSFUL;
        }
        desc->Type = type;
        desc->Flags = (USHORT)((desc->Flags & ~(USHORT)0x0E00u) | flag);
        desc->MinAddress = min_a;
        desc->MaxAddress = max_a;
        desc->Length = (ULONG)(len >> shift);
        desc->Alignment = (ULONG)(align >> shift);
        return ST_SUCCESS;
    }
    if (len > 0xFFFFFFFFULL || align > 0xFFFFFFFFULL) return ST_UNSUCCESSFUL;
    desc->Type = type;
    desc->MinAddress = min_a;
    desc->MaxAddress = max_a;
    desc->Length = (ULONG)len;
    desc->Alignment = (ULONG)align;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFindClosestEncodableLength(ULONG64 src_len, ULONG64 *target_len)
{
    NTSTATUS pst = 0;
    if (!target_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(target_len, sizeof *target_len, &pst)) return pst;
    *target_len = 0;
    if (src_len <= 0xFFFFFFFFULL) { *target_len = src_len; return ST_SUCCESS; }
    for (ULONG sh : { 8u, 16u, 32u }) {
        ULONG64 mask = (1ULL << sh) - 1ULL;
        if (src_len > UINT64_MAX - mask) continue;
        ULONG64 rounded = (src_len + mask) & ~mask;
        if ((rounded >> sh) <= 0xFFFFFFFFULL) {
            *target_len = rounded;
            return ST_SUCCESS;
        }
    }
    return ST_UNSUCCESSFUL;
}

TT_EXPORTS("ntdll", ntdll_rtl_range,
    TT_X(RtlInitializeRangeList), TT_X(RtlFreeRangeList), TT_X(RtlCopyRangeList),
    TT_X(RtlAddRange), TT_X(RtlDeleteRange), TT_X(RtlDeleteOwnersRanges),
    TT_X(RtlFindRange), TT_X(RtlGetFirstRange), TT_X(RtlGetNextRange),
    TT_X(RtlIsRangeAvailable), TT_X(RtlMergeRangeLists), TT_X(RtlInvertRangeList),
    /* BitMap / BitMapEx (28) */
    TT_X(RtlSetBit), TT_X(RtlClearBit), TT_X(RtlTestBit), TT_X(RtlCopyBitMap), TT_X(RtlExtractBitMap),
    TT_X(RtlInterlockedSetBitRun), TT_X(RtlInterlockedClearBitRun),
    TT_X(RtlNumberOfClearBitsInRange), TT_X(RtlNumberOfSetBitsInRange), TT_X(RtlNumberOfSetBitsUlongPtr),
    TT_X(RtlInitializeBitMapEx), TT_X(RtlSetBitEx), TT_X(RtlClearBitEx), TT_X(RtlTestBitEx),
    TT_X(RtlSetAllBitsEx), TT_X(RtlClearAllBitsEx), TT_X(RtlSetBitsEx), TT_X(RtlClearBitsEx),
    TT_X(RtlAreBitsClearEx), TT_X(RtlFindClearBitsEx), TT_X(RtlFindClearBitsAndSetEx),
    TT_X(RtlFindSetBitsEx), TT_X(RtlFindSetBitsAndClearEx), TT_X(RtlNumberOfClearBitsEx),
    TT_X(RtlNumberOfSetBitsEx), TT_X(RtlInterlockedClearBitRunEx),
    TT_X(RtlLengthCurrentClearRunForwardEx), TT_X(RtlLengthCurrentClearRunBackwardEx),
    /* HashTable (18) */
    TT_X(RtlCreateHashTable), TT_X(RtlCreateHashTableEx), TT_X(RtlDeleteHashTable),
    TT_X(RtlInsertEntryHashTable), TT_X(RtlRemoveEntryHashTable), TT_X(RtlLookupEntryHashTable),
    TT_X(RtlGetNextEntryHashTable), TT_X(RtlExpandHashTable), TT_X(RtlContractHashTable),
    TT_X(RtlInitEnumerationHashTable), TT_X(RtlEnumerateEntryHashTable), TT_X(RtlEndEnumerationHashTable),
    TT_X(RtlInitStrongEnumerationHashTable), TT_X(RtlStronglyEnumerateEntryHashTable), TT_X(RtlEndStrongEnumerationHashTable),
    TT_X(RtlInitWeakEnumerationHashTable), TT_X(RtlWeaklyEnumerateEntryHashTable), TT_X(RtlEndWeakEnumerationHashTable),
    /* AVL (2) */
    TT_X(RtlAvlInsertNodeEx), TT_X(RtlAvlRemoveNode),
    /* CRC / DecompressEx / Mem / Udiv128 (6) */
    TT_X(RtlCrc32), TT_X(RtlCrc64),
    TT_X(RtlIsZeroMemory), TT_X(RtlCopyMappedMemory), TT_X(RtlUdiv128),
    /* Ethernet (4) */
    TT_X(RtlEthernetAddressToStringA), TT_X(RtlEthernetAddressToStringW),
    TT_X(RtlEthernetStringToAddressA), TT_X(RtlEthernetStringToAddressW),
    /* CorrelationVector (4) */
    TT_X(RtlInitializeCorrelationVector), TT_X(RtlValidateCorrelationVector),
    TT_X(RtlIncrementCorrelationVector), TT_X(RtlExtendCorrelationVector),
    /* NonVolatile Memory (8) */
    TT_X(RtlGetNonVolatileToken), TT_X(RtlFreeNonVolatileToken), TT_X(RtlFlushNonVolatileMemory),
    TT_X(RtlDrainNonVolatileFlush), TT_X(RtlWriteNonVolatileMemory), TT_X(RtlFillNonVolatileMemory),
    TT_X(RtlFlushNonVolatileMemoryRanges), TT_X(RtlFillMemoryNonTemporal),
    /* MemoryBlockLookaside (8) & MemoryZone (7) */
    TT_X(RtlCreateMemoryBlockLookaside), TT_X(RtlDestroyMemoryBlockLookaside),
    TT_X(RtlAllocateMemoryBlockLookaside), TT_X(RtlFreeMemoryBlockLookaside),
    TT_X(RtlExtendMemoryBlockLookaside), TT_X(RtlResetMemoryBlockLookaside),
    TT_X(RtlLockMemoryBlockLookaside), TT_X(RtlUnlockMemoryBlockLookaside),
    TT_X(RtlCreateMemoryZone), TT_X(RtlDestroyMemoryZone), TT_X(RtlAllocateMemoryZone),
    TT_X(RtlExtendMemoryZone), TT_X(RtlResetMemoryZone), TT_X(RtlLockMemoryZone), TT_X(RtlUnlockMemoryZone),
    /* PointerMapping (3) & PropertyStore (3) */
    TT_X(RtlCompareExchangePointerMapping), TT_X(RtlQueryPointerMapping), TT_X(RtlRemovePointerMapping),
    TT_X(RtlCompareExchangePropertyStore), TT_X(RtlQueryPropertyStore), TT_X(RtlRemovePropertyStore),
    /* Cm / Io MemIoResource (5) */
    TT_X(RtlCmDecodeMemIoResource), TT_X(RtlCmEncodeMemIoResource),
    TT_X(RtlIoDecodeMemIoResource), TT_X(RtlIoEncodeMemIoResource), TT_X(RtlFindClosestEncodableLength))
