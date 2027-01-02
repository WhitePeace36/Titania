/*
 * comctl32: dynamic pointer and structure arrays (DPA_*, DSA_*), the comctl32 heap (Alloc,
 * ReAlloc, Free, GetSize) and the string helpers Str_GetPtr / Str_SetPtr.
 *
 * The array headers have Windows' layout, because the SDK's DPA_GetPtrCount, DPA_GetPtrPtr and
 * DSA_GetItemCount macros read them directly: the item count first, then the data pointer.
 * Memory comes from LocalAlloc, as comctl32's own heap functions do on Windows.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/plain_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/com_publish.h"
#include "merge_sort.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>

namespace {

void *mem_alloc(size_t n) { return tt_LocalAlloc(0x40 /* LMEM_ZEROINIT */, n); }
void *mem_realloc(void *p, size_t n) { return p ? tt_LocalReAlloc(p, n, 0x40 | 0x2 /* LMEM_ZEROINIT | LMEM_MOVEABLE */) : mem_alloc(n); }
void mem_free(void *p) { if (p) tt_LocalFree(p); }
size_t mem_size(void *p) { return p ? tt_LocalSize(p) : 0; }

void *heap_default(void)
{
    typedef HANDLE (WINAPI *gph_t)(void);
    static void *slot_; gph_t const gph = (gph_t)tt_cached_builtin(&slot_, "kernel32", "GetProcessHeap");
    return gph();
}
void *heap_alloc(HANDLE h, size_t n)
{
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    static void *slot_; ha_t const ha = (ha_t)tt_cached_builtin(&slot_, "kernel32", "HeapAlloc");
    return ha(h ? h : heap_default(), 0x00000008 /* HEAP_ZERO_MEMORY */, n);
}
void *heap_realloc(HANDLE h, void *p, size_t n)
{
    if (!p) return heap_alloc(h, n);
    typedef void *(WINAPI *hr_t)(HANDLE, DWORD, void *, SIZE_T);
    static void *slot_; hr_t const hr = (hr_t)tt_cached_builtin(&slot_, "kernel32", "HeapReAlloc");
    return hr(h ? h : heap_default(), 0x00000008 /* HEAP_ZERO_MEMORY */, p, n);
}
void heap_free(HANDLE h, void *p)
{
    if (!p) return;
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    static void *slot_; hf_t const hf = (hf_t)tt_cached_builtin(&slot_, "kernel32", "HeapFree");
    hf(h ? h : heap_default(), 0, p);
}

struct DPA { int count; void **ptrs; HANDLE heap; int grow, max; };
struct DSA { int count; void *data; int max, item_size, grow; };
struct DPASTREAMINFO_ { int iPos; void *pvItem; };
struct DPA_STREAM_HDR { DWORD dwSize; DWORD dwVersion; DWORD dwItems; };
typedef int (WINAPI *dpa_compare_t)(void *, void *, LPARAM);
typedef int (WINAPI *enum_t)(void *, void *);
typedef void *(WINAPI *merge_t)(UINT, void *, void *, LPARAM);
typedef HRESULT (WINAPI *dpa_stream_t)(DPASTREAMINFO_ *, void *, void *);

struct LiveArr { uint32_t pins; bool destroyed; bool retired; };
pthread_mutex_t g_dpa_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, LiveArr> g_dpa_live;
std::unordered_map<void *, LiveArr> g_dsa_live;
bool g_dpa_dirty = false;
bool g_dsa_dirty = false;

void dpa_sweep_locked(void)
{
    if (!g_dpa_dirty) return;
    g_dpa_dirty = false;
    for (auto it = g_dpa_live.begin(); it != g_dpa_live.end(); ) {
        if (it->second.retired && it->second.pins == 0) it = g_dpa_live.erase(it);
        else ++it;
    }
}
void dsa_sweep_locked(void)
{
    if (!g_dsa_dirty) return;
    g_dsa_dirty = false;
    for (auto it = g_dsa_live.begin(); it != g_dsa_live.end(); ) {
        if (it->second.retired && it->second.pins == 0) it = g_dsa_live.erase(it);
        else ++it;
    }
}

void dpa_free_raw(DPA *d)
{
    DPA snap{};
    if (!d || !tt_peek_copy(&snap, d, sizeof snap)) return;
    heap_free(snap.heap, snap.ptrs);
    heap_free(snap.heap, d);
}
void dsa_free_raw(DSA *d)
{
    DSA snap{};
    if (!d || !tt_peek_copy(&snap, d, sizeof snap)) return;
    mem_free(snap.data);
    mem_free(d);
}
void dpa_unpin_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(g_dpa_lock);
    auto it = g_dpa_live.find(p);
    if (it != g_dpa_live.end() && it->second.pins > 0) {
        if (--it->second.pins == 0 && it->second.destroyed && tt_unwind_ending) {
            it->second.retired = true;
            g_dpa_dirty = true;
        }
    }
}
void dpa_free_undo(void *p)
{
    if (!p) return;
    bool do_free = false;
    {
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dpa_live.find(p);
        if (it != g_dpa_live.end() && it->second.pins == 0 && it->second.destroyed && !it->second.retired) {
            g_dpa_live.erase(it);
            do_free = true;
        }
    }
    if (do_free) dpa_free_raw((DPA *)p);
}
void dsa_unpin_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(g_dpa_lock);
    auto it = g_dsa_live.find(p);
    if (it != g_dsa_live.end() && it->second.pins > 0) {
        if (--it->second.pins == 0 && it->second.destroyed && tt_unwind_ending) {
            it->second.retired = true;
            g_dsa_dirty = true;
        }
    }
}
void dsa_free_undo(void *p)
{
    if (!p) return;
    bool do_free = false;
    {
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dsa_live.find(p);
        if (it != g_dsa_live.end() && it->second.pins == 0 && it->second.destroyed && !it->second.retired) {
            g_dsa_live.erase(it);
            do_free = true;
        }
    }
    if (do_free) dsa_free_raw((DSA *)p);
}
struct DpaPin {
    DPA *d = nullptr;
    tt::UnwindUndo free_undo;
    tt::UnwindUndo pin_undo;
    __attribute__((always_inline)) explicit DpaPin(DPA *p)
        : free_undo((void *)nullptr, dpa_free_undo, /*at_end=*/false),
          pin_undo((void *)nullptr, dpa_unpin_undo, /*at_end=*/true)
    {
        if (!p) return;
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dpa_live.find(p);
        if (it != g_dpa_live.end() && !it->second.retired) {
            it->second.pins++;
            d = p;
            free_undo.held(p);
            pin_undo.held(p);
        }
    }
    __attribute__((always_inline)) ~DpaPin()
    {
        if (!d) return;
        bool do_free = false;
        {
            tt::SysvScopedLock l(g_dpa_lock);
            pin_undo.end();
            free_undo.end();
            auto it = g_dpa_live.find(d);
            if (it != g_dpa_live.end() && it->second.pins > 0) {
                if (--it->second.pins == 0 && it->second.destroyed) {
                    g_dpa_live.erase(it);
                    do_free = true;
                }
            }
        }
        if (do_free) dpa_free_raw(d);
    }
    DpaPin(const DpaPin &) = delete;
    DpaPin &operator=(const DpaPin &) = delete;
    bool destroyed() const
    {
        if (!d) return false;
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dpa_live.find(d);
        return it == g_dpa_live.end() || it->second.destroyed;
    }
};
struct DsaPin {
    DSA *d = nullptr;
    tt::UnwindUndo free_undo;
    tt::UnwindUndo pin_undo;
    __attribute__((always_inline)) explicit DsaPin(DSA *p)
        : free_undo((void *)nullptr, dsa_free_undo, /*at_end=*/false),
          pin_undo((void *)nullptr, dsa_unpin_undo, /*at_end=*/true)
    {
        if (!p) return;
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dsa_live.find(p);
        if (it != g_dsa_live.end() && !it->second.retired) {
            it->second.pins++;
            d = p;
            free_undo.held(p);
            pin_undo.held(p);
        }
    }
    __attribute__((always_inline)) ~DsaPin()
    {
        if (!d) return;
        bool do_free = false;
        {
            tt::SysvScopedLock l(g_dpa_lock);
            pin_undo.end();
            free_undo.end();
            auto it = g_dsa_live.find(d);
            if (it != g_dsa_live.end() && it->second.pins > 0) {
                if (--it->second.pins == 0 && it->second.destroyed) {
                    g_dsa_live.erase(it);
                    do_free = true;
                }
            }
        }
        if (do_free) dsa_free_raw(d);
    }
    DsaPin(const DsaPin &) = delete;
    DsaPin &operator=(const DsaPin &) = delete;
    bool destroyed() const
    {
        if (!d) return false;
        tt::SysvScopedLock l(g_dpa_lock);
        auto it = g_dsa_live.find(d);
        return it == g_dsa_live.end() || it->second.destroyed;
    }
};

struct dpa_IStream;
struct dpa_IStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(dpa_IStream *, const void *, void **);
    ULONG (WINAPI *AddRef)(dpa_IStream *);
    ULONG (WINAPI *Release)(dpa_IStream *);
    HRESULT (WINAPI *Read)(dpa_IStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(dpa_IStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(dpa_IStream *, int64_t, DWORD, uint64_t *);
};
struct dpa_IStream { const dpa_IStreamVtbl *lpVtbl; };

/* d's ptrs, writable for n (> 0) entries, grown past max when needed. One read of the header: another thread changing it
 * cannot size the buffer from two different headers (or make grow 0 between the check and the division) */
void **dpa_reserve(DPA *d, int n)
{
    DPA s{};
    size_t need = 0;
    if (!d || n <= 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || !s.heap || s.count < 0 || s.max < 0 ||
        s.count > s.max || !tt::checked_mul((size_t)n, sizeof(void *), &need))
        return nullptr;
    if (n <= s.max) return s.ptrs && tt_mem_writable(s.ptrs, need) ? s.ptrs : nullptr;
    int grow = s.grow > 0 ? s.grow : 8, rem = 0, nmax = 0;
    size_t bytes = 0;
    void **p = nullptr;
    if (!tt::checked_add(n, grow - 1, &rem) || !tt::checked_mul(rem / grow, grow, &nmax) || nmax < n ||
        !tt::checked_mul((size_t)nmax, sizeof(void *), &bytes) || !(p = (void **)heap_realloc(s.heap, s.ptrs, bytes))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return tt_poke(&d->ptrs, p) && tt_poke(&d->max, nmax) ? p : nullptr;
}

}   // namespace

static WINAPI void *tt_Alloc(DWORD n) { return mem_alloc(n); }
static WINAPI void *tt_ReAlloc(void *p, DWORD n) { return mem_realloc(p, n); }
static WINAPI BOOL tt_Free(void *p) { mem_free(p); return TRUE; }
static WINAPI DWORD tt_GetSize(void *p) { return (DWORD)mem_size(p); }

/* ---- DPA ---- */
static WINAPI DPA *tt_DPA_CreateEx(int grow, HANDLE heap)
{
    HANDLE h = heap ? heap : heap_default();
    DPA *d = (DPA *)heap_alloc(h, sizeof *d);
    if (!d) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    d->grow = grow > 0 ? grow : 8; d->heap = h;
    bool inserted = false;
    {
        tt::SysvScopedLock l(g_dpa_lock);
        dpa_sweep_locked();
        if (g_dpa_live.find(d) != g_dpa_live.end() || tt::try_hash_insert_probe(g_dpa_live)) {
            g_dpa_live[d] = { 0, false, false };
            inserted = true;
        }
    }
    if (!inserted) {
        heap_free(h, d);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return d;
}
static WINAPI DPA *tt_DPA_Create(int grow) { return tt_DPA_CreateEx(grow, nullptr); }
static WINAPI BOOL tt_DPA_Destroy(DPA *d)
{
    if (!d) return TRUE;
    bool found = false, do_free = false;
    {
        tt::ScopedLock l(g_dpa_lock);
        auto it = g_dpa_live.find(d);
        if (it != g_dpa_live.end()) {
            found = true;
            if (it->second.destroyed) return TRUE;
            it->second.destroyed = true;
            if (it->second.pins == 0) {
                g_dpa_live.erase(it);
                do_free = true;
            }
        }
    }
    if (!found || do_free) dpa_free_raw(d);
    return TRUE;
}
static WINAPI BOOL tt_DPA_Grow(DPA *d, int grow)
{
    DPA s{};
    if (!d || grow < 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s)) return FALSE;
    if (grow > s.max) {
        if (!dpa_reserve(d, grow)) return FALSE;
        if (s.grow < 256) tt_poke(&d->grow, s.grow > 128 ? 256 : (int)((unsigned)s.grow * 2u));
    }
    return TRUE;
}
static WINAPI void *tt_DPA_GetPtr(DPA *d, INT_PTR i)
{
    DPA s{};
    size_t off = 0;
    void *out = nullptr;
    if (!d || i < 0 || !tt_mem_readable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        i >= s.count || !s.ptrs || !tt::checked_mul((size_t)i, sizeof(void *), &off) ||
        (uintptr_t)s.ptrs > UINTPTR_MAX - off)
        return nullptr;
    const void *slot = (const BYTE *)s.ptrs + off;
    return tt_mem_readable(slot, sizeof(void *)) && tt_peek_ptr(slot, &out) ? out : nullptr;
}
static WINAPI int tt_DPA_GetPtrIndex(DPA *d, const void *p)
{
    DPA s{};
    size_t bytes = 0;
    if (!d || !tt_mem_readable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        s.count <= 0 || !s.ptrs || !tt::checked_mul((size_t)s.count, sizeof(void *), &bytes) ||
        !tt_mem_readable(s.ptrs, bytes))
        return -1;
    for (int i = 0; i < s.count; i++) {
        void *cur = nullptr;
        if (!tt_peek_ptr(s.ptrs + i, &cur)) return -1;
        if (cur == p) return i;
    }
    return -1;
}
static WINAPI BOOL tt_DPA_SetPtr(DPA *d, int i, void *p)
{
    DPA s{};
    if (!d || i < 0 || i == INT_MAX || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || s.count < 0) return FALSE;
    const int n = i >= s.count ? i + 1 : s.count;   /* grows the array, the gap is zeroed */
    void **ptrs = dpa_reserve(d, n);
    if (!ptrs) return FALSE;
    if (i > s.count && !tt_poke_zero(ptrs + s.count, (size_t)(i - s.count) * sizeof(void *))) return FALSE;
    if (!tt::com_poke_ptr_ms(ptrs + i, p)) return FALSE;
    return n == s.count || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)n);
}
static WINAPI int tt_DPA_InsertPtr(DPA *d, int i, void *p)
{
    DPA s{};
    if (!d || i < 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || s.count < 0 || s.count == INT_MAX) return -1;
    if (i > s.count) i = s.count;
    void **ptrs = dpa_reserve(d, s.count + 1);
    if (!ptrs) return -1;
    if (i < s.count && !tt_copy_guest(ptrs + i + 1, ptrs + i, (size_t)(s.count - i) * sizeof(void *))) return -1;
    if (!tt::com_poke_ptr_ms(ptrs + i, p)) return -1;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)(s.count + 1)) ? i : -1;
}
static WINAPI void *tt_DPA_DeletePtr(DPA *d, int i)
{
    DPA s{};
    void **ptrs = nullptr;
    if (!d || i < 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || i >= s.count ||
        !(ptrs = dpa_reserve(d, s.count))) return nullptr;
    void *p = nullptr;
    if (!tt_peek_ptr(ptrs + i, &p)) return nullptr;
    if (i + 1 < s.count && !tt_copy_guest(ptrs + i, ptrs + i + 1, (size_t)(s.count - i - 1) * sizeof(void *))) return nullptr;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)(s.count - 1)) ? p : nullptr;
}
static WINAPI BOOL tt_DPA_DeleteAllPtrs(DPA *d)
{
    return d && tt_mem_writable(d, sizeof(*d)) && tt_poke(&d->count, 0) ? TRUE : FALSE;
}
static WINAPI DPA *tt_DPA_Clone(DPA *src, DPA *dst)
{
    DPA s{};
    size_t bytes = 0;
    if (!src || !tt_peek_copy(&s, src, sizeof s) || s.count < 0) return nullptr;
    if (s.count && (!s.ptrs || !tt::checked_mul((size_t)s.count, sizeof(void *), &bytes) || !tt_mem_readable(s.ptrs, bytes)))
        return nullptr;
    bool owned = !dst;
    if (owned) { dst = tt_DPA_CreateEx(s.grow, s.heap); if (!dst) return nullptr; }
    void **ptrs = nullptr;
    if ((s.count && (!(ptrs = dpa_reserve(dst, s.count)) || !tt_copy_guest(ptrs, s.ptrs, bytes))) ||
        !tt_poke(&dst->count, s.count)) {
        if (owned) tt_DPA_Destroy(dst);
        return nullptr;
    }
    return dst;
}
/* a stable sort, as Windows' merge sort */
static WINAPI BOOL tt_DPA_Sort(DPA *d, dpa_compare_t cmp, LPARAM lp)
{
    if (!d || !cmp || !tt_code_callable((const void *)cmp) || !tt_mem_writable(d, sizeof(*d))) return FALSE;
    DpaPin pin(d);
    if (pin.destroyed()) return FALSE;
    DPA hdr{};
    if (!tt_peek_copy(&hdr, d, sizeof hdr) || hdr.count < 0) return FALSE;
    int cnt = hdr.count;
    if (cnt <= 1) return TRUE;
    void **src_ptrs = hdr.ptrs;
    size_t bytes = 0;
    if (!src_ptrs || !tt::checked_mul((size_t)cnt, sizeof(void *), &bytes) || !tt_mem_readable(src_ptrs, bytes)) return FALSE;
    void **tmp = (void **)malloc(bytes);
    if (!tmp) return FALSE;
    tt::Malloc<void *> tmp_guard(tmp);
    tt::UnwindUndo tmp_undo(tmp, free);
    if (!tt_peek_copy(tmp, src_ptrs, bytes)) return FALSE;
    if (!tt::merge_sort(tmp, (size_t)cnt, [&](void *a, void *b) {
        tt::AppCall app;
        return cmp(a, b, lp) < 0;
    })) return FALSE;
    if (pin.destroyed()) return FALSE;
    DPA snap{};
    if (!tt_peek_copy(&snap, d, sizeof snap) || snap.count < 0 || !snap.ptrs) return FALSE;
    int wcnt = snap.count < cnt ? snap.count : cnt;
    if (wcnt > 0 && !tt_poke_copy(snap.ptrs, tmp, (size_t)wcnt * sizeof(void *))) return FALSE;
    return TRUE;
}
static WINAPI int tt_DPA_Search(DPA *d, void *find, int start, dpa_compare_t cmp, LPARAM lp, UINT opts)
{
    if (!d || !cmp || !tt_code_callable((const void *)cmp) || !find || !tt_mem_readable(d, sizeof(*d))) return -1;
    DpaPin pin(d);
    if (pin.destroyed()) return -1;
    DPA snap{};
    if (!tt_peek_copy(&snap, d, sizeof snap) || snap.count < 0 || (snap.count > 0 && !snap.ptrs)) return -1;
    if (opts & 1 /* DPAS_SORTED */) {
        int l = 0, r = snap.count - 1;
        while (r >= l) {
            if (pin.destroyed() || !tt_peek_copy(&snap, d, sizeof snap) || snap.count <= 0 || !snap.ptrs) return -1;
            if (r >= snap.count) r = snap.count - 1;
            if (l > r) break;
            int x = l + (r - l) / 2, n;
            void *item = nullptr;
            if (!tt_peek_ptr(snap.ptrs + x, &item)) return -1;
            { tt::AppCall app; n = cmp(find, item, lp); }
            if (n == 0) {
                while (x > 0) {
                    if (pin.destroyed() || !tt_peek_copy(&snap, d, sizeof snap) || x - 1 >= snap.count || !snap.ptrs) return -1;
                    void *pitem = nullptr;
                    if (!tt_peek_ptr(snap.ptrs + (x - 1), &pitem)) return -1;
                    int prev;
                    { tt::AppCall app; prev = cmp(find, pitem, lp); }
                    if (prev != 0) break;
                    x--;
                }
                return x;
            }
            if (n < 0) r = x - 1; else l = x + 1;
        }
        if (pin.destroyed()) return -1;
        if (opts & (2 | 4) /* DPAS_INSERTBEFORE | DPAS_INSERTAFTER */) return l;
        return -1;
    }
    if (start < -1) return -1;
    for (int i = start < 0 ? 0 : start; ; i++) {
        if (pin.destroyed() || !tt_peek_copy(&snap, d, sizeof snap) || i >= snap.count || !snap.ptrs) return -1;
        void *item = nullptr;
        if (!tt_peek_ptr(snap.ptrs + i, &item)) return -1;
        int n;
        { tt::AppCall app; n = cmp(find, item, lp); }
        if (n == 0) return i;
    }
}
static WINAPI void tt_DPA_EnumCallback(DPA *d, enum_t f, void *data)
{
    if (!d || !f || !tt_code_callable((const void *)f) || !tt_mem_readable(d, sizeof(*d))) return;
    DpaPin pin(d);
    for (int i = 0; ; i++) {
        if (pin.destroyed()) return;
        DPA snap{};
        if (!tt_peek_copy(&snap, d, sizeof snap) || i >= snap.count || !snap.ptrs) return;
        void *item = nullptr;
        if (!tt_peek_ptr(snap.ptrs + i, &item)) return;
        int cont;
        { tt::AppCall app; cont = f(item, data); }
        if (!cont) return;
    }
}
static WINAPI void tt_DPA_DestroyCallback(DPA *d, enum_t f, void *data)
{
    if (!d) return;
    DpaPin pin(d);
    if (f && tt_code_callable((const void *)f)) tt_DPA_EnumCallback(d, f, data);
    tt_DPA_Destroy(d);
}
static WINAPI __attribute__((no_stack_protector)) ULONGLONG tt_DPA_GetSize(DPA *d)
{
    DPA s{};
    if (!d || !tt_mem_readable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || s.max < 0)
        return 0;
    return (ULONGLONG)sizeof(*d) + (ULONGLONG)(uint32_t)s.max * (ULONGLONG)sizeof(void *);
}
/* DPA_Merge: both arrays sorted by cmp (DPAM_SORTED: already); items of 2 not in 1 are inserted
 * (DPAM_UNION) or items of 1 not in 2 deleted (DPAM_INTERSECT); matching ones are merged */
static WINAPI BOOL tt_DPA_Merge(DPA *d1, DPA *d2, DWORD flags, dpa_compare_t cmp, merge_t merge, LPARAM lp)
{
    enum { DPAM_SORTED = 1, DPAM_NORMAL = 2, DPAM_UNION = 4, DPAM_INTERSECT = 8 };
    enum { DPAMM_MERGE = 1, DPAMM_DELETE = 2, DPAMM_INSERT = 3 };
    DPA init1{}, init2{};
    if (!d1 || !d2 || !cmp || !merge || !tt_code_callable((const void *)cmp) || !tt_code_callable((const void *)merge) ||
        !tt_mem_writable(d1, sizeof(*d1)) || !tt_mem_readable(d2, sizeof(*d2)) ||
        !tt_peek_copy(&init1, d1, sizeof init1) || !tt_peek_copy(&init2, d2, sizeof init2) ||
        init1.count < 0 || init2.count < 0 ||
        (init1.count > 0 && !init1.ptrs) || (init2.count > 0 && !init2.ptrs)) return FALSE;
    DpaPin pin1(d1);
    DpaPin pin2(d2);
    if (pin1.destroyed() || pin2.destroyed()) return FALSE;
    if (!(flags & DPAM_SORTED)) {
        if (!tt_DPA_Sort(d1, cmp, lp) || !tt_DPA_Sort(d2, cmp, lp)) return FALSE;
        if (pin1.destroyed() || pin2.destroyed()) return FALSE;
    }
    DPA s1{}, s2{};
    if (!tt_peek_copy(&s1, d1, sizeof s1) || !tt_peek_copy(&s2, d2, sizeof s2)) return FALSE;
    int i = s1.count - 1, j = s2.count - 1;
    while (i >= 0 || j >= 0) {   /* from the ends, so insertions do not move what is still to come */
        if (pin1.destroyed() || pin2.destroyed()) return FALSE;
        if (!tt_peek_copy(&s1, d1, sizeof s1) || !tt_peek_copy(&s2, d2, sizeof s2)) return FALSE;
        if (i >= s1.count) i = s1.count - 1;
        if (j >= s2.count) j = s2.count - 1;
        if (i < 0 && j < 0) break;
        void *p1 = nullptr, *p2 = nullptr;
        if (i >= 0 && (!s1.ptrs || !tt_peek_ptr(s1.ptrs + i, &p1))) return FALSE;
        if (j >= 0 && (!s2.ptrs || !tt_peek_ptr(s2.ptrs + j, &p2))) return FALSE;
        int n;
        if (i < 0) n = -1;
        else if (j < 0) n = 1;
        else { tt::AppCall app; n = cmp(p1, p2, lp); }
        if (pin1.destroyed() || pin2.destroyed()) return FALSE;
        if (n == 0) {
            void *m;
            { tt::AppCall app; m = merge(DPAMM_MERGE, p1, p2, lp); }
            if (pin1.destroyed()) return FALSE;
            if (m) {
                if (!tt_peek_copy(&s1, d1, sizeof s1) || i >= s1.count || !s1.ptrs || !tt_poke(s1.ptrs + i, m))
                    return FALSE;
            }
            i--; j--;
        } else if (n > 0) {   /* only in 1 */
            if (flags & DPAM_INTERSECT) {
                size_t bytes = 0;
                if (!tt_mem_writable(d1, sizeof(*d1)) || !tt_peek_copy(&s1, d1, sizeof s1) ||
                    i >= s1.count || !s1.ptrs ||
                    !tt::checked_mul((size_t)s1.count, sizeof(void *), &bytes) ||
                    !tt_mem_writable(s1.ptrs, bytes))
                    return FALSE;
                void *p = tt_DPA_DeletePtr(d1, i);
                { tt::AppCall app; merge(DPAMM_DELETE, p, nullptr, lp); }
            }
            i--;
        } else {              /* only in 2 */
            if (flags & DPAM_UNION) {
                void *p;
                { tt::AppCall app; p = merge(DPAMM_INSERT, p2, nullptr, lp); }
                if (pin1.destroyed()) return FALSE;
                if (p) {
                    if (!tt_mem_writable(d1, sizeof(*d1)) || !tt_peek_copy(&s1, d1, sizeof s1) || s1.count < 0)
                        return FALSE;
                    int pos = (i + 1 <= s1.count) ? (i + 1) : s1.count;
                    if (tt_DPA_InsertPtr(d1, pos, p) < 0) return FALSE;
                }
            }
            j--;
        }
    }
    return !pin1.destroyed() && !pin2.destroyed();
}

static bool snapshot_dpa_stream_vtbl(void *pstream, dpa_IStreamVtbl *out)
{
    if (!pstream) return false;
    void *lpVtbl_raw = nullptr;
    if (!tt_peek_ptr(pstream, &lpVtbl_raw) || !lpVtbl_raw) return false;
    const auto *lpVtbl = static_cast<const dpa_IStreamVtbl *>(lpVtbl_raw);
    dpa_IStreamVtbl v{};
    if (!tt_peek_copy(&v, lpVtbl, sizeof v)) return false;
    const void *slots[6] = {
        (const void *)v.QueryInterface, (const void *)v.AddRef, (const void *)v.Release,
        (const void *)v.Read, (const void *)v.Write, (const void *)v.Seek
    };
    for (const void *s : slots) {
        if (!tt_code_callable(s)) return false;
    }
    *out = v;
    return true;
}

static WINAPI HRESULT tt_DPA_LoadStream(DPA **phdpa, dpa_stream_t pfn, void *pstream, void *inst)
{
    if (!phdpa || !pfn || !pstream) return E_INVALIDARG;
    if (!tt_code_callable((const void *)pfn) || !tt::com_clear(phdpa)) return E_INVALIDARG;
    dpa_IStreamVtbl vtbl{};
    if (!snapshot_dpa_stream_vtbl(pstream, &vtbl)) return E_INVALIDARG;
    dpa_IStream *stm = (dpa_IStream *)pstream;

    uint64_t start_pos = 0;
    HRESULT shr;
    { tt::AppCall app; shr = vtbl.Seek(stm, 0, 1 /* STREAM_SEEK_CUR */, &start_pos); }
    if (shr < 0) return E_FAIL;

    DPA_STREAM_HDR hdr = {};
    ULONG rd = 0;
    HRESULT hr;
    { tt::AppCall app; hr = vtbl.Read(stm, &hdr, (ULONG)sizeof hdr, &rd); }
    if (hr < 0 || rd < sizeof hdr || hdr.dwSize < sizeof hdr || hdr.dwVersion != 1 || hdr.dwItems > (DWORD)INT_MAX) {
        { tt::AppCall app; vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
        return E_FAIL;
    }

    int init_grow = hdr.dwItems > 0 ? (int)std::min<DWORD>(hdr.dwItems, 256u) : 8;
    DPA *d = tt_DPA_Create(init_grow);
    if (!d) {
        { tt::AppCall app; vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo dpa_undo(d, [](void *p) { tt_DPA_Destroy((DPA *)p); });
    int count = d->count;
    HRESULT res = S_OK;
    for (DWORD i = 0; i < hdr.dwItems; i++) {
        DPASTREAMINFO_ info = { count, nullptr };
        HRESULT cb_hr;
        { tt::AppCall app; cb_hr = pfn(&info, pstream, inst); }
        if (cb_hr == S_OK) {
            if (count == d->max) {
                int want = count + 1;
                if (d->max > 0) {
                    int dbl = d->max <= INT_MAX / 2 ? d->max * 2 : INT_MAX;
                    if (dbl > want) want = dbl;
                }
                if ((DWORD)want > hdr.dwItems) want = (int)hdr.dwItems;
                if (!dpa_reserve(d, want) && (want == count + 1 || !dpa_reserve(d, count + 1))) {
                    res = E_OUTOFMEMORY;
                    break;
                }
            }
            d->ptrs[count++] = info.pvItem;
            d->count = count;
        } else if (cb_hr == S_FALSE) {
            res = S_FALSE;
        } else {
            res = S_FALSE;
            break;
        }
    }
    dpa_undo.end();
    if (res == E_OUTOFMEMORY) {
        tt_DPA_Destroy(d);
        { tt::AppCall app; vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
        return E_OUTOFMEMORY;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phdpa), d)) {
        tt_DPA_Destroy(d);
        return E_INVALIDARG;
    }
    return res;
}

static WINAPI HRESULT tt_DPA_SaveStream(DPA *d, dpa_stream_t pfn, void *pstream, void *inst)
{
    if (!d || !pfn || !pstream) return E_INVALIDARG;
    if (!tt_code_callable((const void *)pfn)) return E_INVALIDARG;
    DPA dsnap{};
    if (!tt_peek_copy(&dsnap, d, sizeof dsnap)) return E_INVALIDARG;
    int cnt = dsnap.count;
    void **ptrs = dsnap.ptrs;
    size_t bytes = 0;
    if (cnt < 0 || (cnt > 0 && (!ptrs || !tt::checked_mul((size_t)cnt, sizeof(void *), &bytes) ||
        !tt_mem_readable(ptrs, bytes))))
        return E_INVALIDARG;
    dpa_IStreamVtbl vtbl{};
    if (!snapshot_dpa_stream_vtbl(pstream, &vtbl)) return E_INVALIDARG;
    dpa_IStream *stm = (dpa_IStream *)pstream;

    void **items = nullptr;
    if (cnt > 0) {
        items = (void **)malloc(bytes);
        if (!items) return E_OUTOFMEMORY;
        if (!tt_peek_copy(items, ptrs, bytes)) { free(items); return E_INVALIDARG; }
    }
    tt::Malloc<void *> items_guard(items);
    tt::UnwindUndo items_undo(items, free);

    uint64_t start_pos = 0;
    HRESULT shr;
    { tt::AppCall app; shr = vtbl.Seek(stm, 0, 1 /* STREAM_SEEK_CUR */, &start_pos); }
    if (shr < 0) return E_FAIL;

    DPA_STREAM_HDR hdr = { (DWORD)sizeof hdr, 1, (DWORD)cnt };
    ULONG wr = 0;
    HRESULT hr;
    { tt::AppCall app; hr = vtbl.Write(stm, &hdr, (ULONG)sizeof hdr, &wr); }
    if (hr < 0 || wr < sizeof hdr) {
        { tt::AppCall app; vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
        return E_FAIL;
    }

    HRESULT res = S_OK;
    DWORD saved = 0;
    for (int i = 0; i < cnt; i++) {
        DPASTREAMINFO_ info = { i, items[(size_t)i] };
        HRESULT cb_hr;
        { tt::AppCall app; cb_hr = pfn(&info, pstream, inst); }
        if (cb_hr == S_OK) {
            saved++;
        } else if (cb_hr == S_FALSE) {
            res = S_FALSE;
        } else {
            res = S_FALSE;
            break;
        }
    }

    uint64_t end_pos = 0;
    { tt::AppCall app; shr = vtbl.Seek(stm, 0, 1 /* STREAM_SEEK_CUR */, &end_pos); }
    if (shr < 0) return E_FAIL;
    hdr.dwSize = end_pos >= start_pos ? (DWORD)(end_pos - start_pos) : (DWORD)sizeof hdr;
    hdr.dwVersion = 1;
    hdr.dwItems = saved;
    { tt::AppCall app; shr = vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
    if (shr < 0) return E_FAIL;
    wr = 0;
    { tt::AppCall app; hr = vtbl.Write(stm, &hdr, (ULONG)sizeof hdr, &wr); }
    { tt::AppCall app; vtbl.Seek(stm, (int64_t)end_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
    if (hr < 0 || wr < sizeof hdr) return E_FAIL;
    return res;
}

/* ---- DSA ---- */
static WINAPI DSA *tt_DSA_Create(int size, int grow)
{
    if (size <= 0) return nullptr;
    DSA *d = (DSA *)mem_alloc(sizeof *d);
    if (!d) return nullptr;
    d->item_size = size; d->grow = grow > 0 ? grow : 1;
    bool inserted = false;
    {
        tt::SysvScopedLock l(g_dpa_lock);
        dsa_sweep_locked();
        if (g_dsa_live.find(d) != g_dsa_live.end() || tt::try_hash_insert_probe(g_dsa_live)) {
            g_dsa_live[d] = { 0, false, false };
            inserted = true;
        }
    }
    if (!inserted) {
        mem_free(d);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return d;
}
static WINAPI BOOL tt_DSA_Destroy(DSA *d)
{
    if (!d) return TRUE;
    bool found = false, do_free = false;
    {
        tt::ScopedLock l(g_dpa_lock);
        auto it = g_dsa_live.find(d);
        if (it != g_dsa_live.end()) {
            found = true;
            if (it->second.destroyed) return TRUE;
            it->second.destroyed = true;
            if (it->second.pins == 0) {
                g_dsa_live.erase(it);
                do_free = true;
            }
        }
    }
    if (!found || do_free) dsa_free_raw(d);
    return TRUE;
}
static WINAPI void *tt_DSA_GetItemPtr(DSA *d, int i)
{
    DSA s{};
    size_t off = 0;
    if (!d || i < 0 || !tt_mem_readable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        i >= s.count || s.item_size <= 0 || !s.data ||
        !tt::checked_mul((size_t)i, (size_t)s.item_size, &off) ||
        (uintptr_t)s.data > UINTPTR_MAX - off)
        return nullptr;
    return (BYTE *)s.data + off;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_DSA_GetItem(DSA *d, int i, void *dst)
{
    DSA s{};
    size_t off = 0;
    if (!d || !dst || i < 0 || !tt_peek_copy(&s, d, sizeof s) || i >= s.count || s.item_size <= 0 || !s.data ||
        !tt::checked_mul((size_t)i, (size_t)s.item_size, &off) ||
        (uintptr_t)s.data > UINTPTR_MAX - off) return FALSE;
    return tt_copy_guest(dst, (BYTE *)s.data + off, (size_t)s.item_size) ? TRUE : FALSE;
}
/* d's data, writable for n (> 0) items of sz bytes (the caller's snapshot of item_size), as dpa_reserve */
static BYTE *dsa_reserve(DSA *d, int n, int sz)
{
    DSA s{};
    size_t need = 0;
    if (!d || n <= 0 || sz <= 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        !tt::checked_mul((size_t)n, (size_t)sz, &need))
        return nullptr;
    if (n <= s.max) return s.data && tt_mem_writable(s.data, need) ? (BYTE *)s.data : nullptr;
    int grow = s.grow > 0 ? s.grow : 1, rem = 0, nmax = 0;
    size_t bytes = 0;
    void *p = nullptr;
    if (!tt::checked_add(n, grow - 1, &rem) || !tt::checked_mul(rem / grow, grow, &nmax) || nmax < n ||
        !tt::checked_mul((size_t)nmax, (size_t)sz, &bytes) || !(p = mem_realloc(s.data, bytes)))
        return nullptr;
    return tt_poke(&d->data, p) && tt_poke(&d->max, nmax) ? (BYTE *)p : nullptr;
}
static WINAPI BOOL tt_DSA_SetItem(DSA *d, int i, void *src)
{
    DSA s{};
    if (!d || i < 0 || i == INT_MAX || !src || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        s.count < 0 || s.item_size <= 0 || !tt_mem_readable(src, (size_t)s.item_size)) return FALSE;
    const int n = i >= s.count ? i + 1 : s.count;
    BYTE *data = dsa_reserve(d, n, s.item_size);
    if (!data) return FALSE;
    const size_t sz = (size_t)s.item_size;
    if (i > s.count && !tt_poke_zero(data + (size_t)s.count * sz, (size_t)(i - s.count) * sz)) return FALSE;
    if (!tt_copy_guest(data + (size_t)i * sz, src, sz)) return FALSE;
    return n == s.count || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)n);
}
static WINAPI int tt_DSA_InsertItem(DSA *d, int i, void *src)
{
    DSA s{};
    if (!d || i < 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || s.count < 0 || s.count == INT_MAX ||
        s.item_size <= 0 || (src && !tt_mem_readable(src, (size_t)s.item_size))) return -1;
    if (i > s.count) i = s.count;
    BYTE *data = dsa_reserve(d, s.count + 1, s.item_size);
    if (!data) return -1;
    const size_t sz = (size_t)s.item_size;
    BYTE *at = data + (size_t)i * sz;
    if (i < s.count && !tt_copy_guest(at + sz, at, (size_t)(s.count - i) * sz)) return -1;
    if (src ? !tt_copy_guest(at, src, sz) : !tt_poke_zero(at, sz)) return -1;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)(s.count + 1)) ? i : -1;
}
static WINAPI BOOL tt_DSA_DeleteItem(DSA *d, int i)
{
    DSA s{};
    BYTE *data = nullptr;
    if (!d || i < 0 || !tt_mem_writable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) || i >= s.count || s.item_size <= 0 ||
        !(data = dsa_reserve(d, s.count, s.item_size))) return FALSE;
    const size_t sz = (size_t)s.item_size;
    BYTE *at = data + (size_t)i * sz;
    if (i + 1 < s.count && !tt_copy_guest(at, at + sz, (size_t)(s.count - i - 1) * sz)) return FALSE;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&d->count), (uint32_t)(s.count - 1));
}
static WINAPI BOOL tt_DSA_DeleteAllItems(DSA *d)
{
    return d && tt_mem_writable(d, sizeof(*d)) && tt_poke(&d->count, 0) ? TRUE : FALSE;
}
static WINAPI void tt_DSA_EnumCallback(DSA *d, enum_t f, void *data)
{
    if (!d || !f || !tt_code_callable((const void *)f) || !tt_mem_readable(d, sizeof(*d))) return;
    DsaPin pin(d);
    for (int i = 0; ; i++) {
        if (pin.destroyed()) return;
        DSA snap{};
        if (!tt_peek_copy(&snap, d, sizeof snap) || i >= snap.count || !snap.data || snap.item_size <= 0) return;
        size_t off = 0;
        if (!tt::checked_mul((size_t)i, (size_t)snap.item_size, &off)) return;
        int cont;
        { tt::AppCall app; cont = f((BYTE *)snap.data + off, data); }
        if (!cont) return;
    }
}
static WINAPI void tt_DSA_DestroyCallback(DSA *d, enum_t f, void *data)
{
    if (!d) return;
    DsaPin pin(d);
    if (f && tt_code_callable((const void *)f)) tt_DSA_EnumCallback(d, f, data);
    tt_DSA_Destroy(d);
}
static WINAPI DSA *tt_DSA_Clone(DSA *d)
{
    DSA s{};
    size_t bytes = 0;
    if (!d || !tt_peek_copy(&s, d, sizeof s) || s.count < 0 || s.item_size <= 0 ||
        !tt::checked_mul((size_t)s.count, (size_t)s.item_size, &bytes)) return nullptr;
    DSA *c = tt_DSA_Create(s.item_size, s.grow);
    BYTE *data = nullptr;
    if (!c || (bytes && (!(data = dsa_reserve(c, s.count, s.item_size)) || !tt_peek_copy(data, s.data, bytes)))) { tt_DSA_Destroy(c); return nullptr; }
    c->count = s.count;
    return c;
}
static WINAPI ULONGLONG tt_DSA_GetSize(DSA *d)
{
    DSA s{};
    if (!d || !tt_mem_readable(d, sizeof(*d)) || !tt_peek_copy(&s, d, sizeof s) ||
        s.max < 0 || s.item_size <= 0)
        return 0;
    return (ULONGLONG)sizeof(*d) + (ULONGLONG)(uint32_t)s.max * (ULONGLONG)(uint32_t)s.item_size;
}

/* ---- strings: Str_SetPtr replaces *dst with a copy (NULL frees it) ---- */
static WINAPI BOOL tt_Str_SetPtrW(WCHAR **dst, const WCHAR *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst))) return FALSE;
    WCHAR *n = nullptr;
    if (src) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(src, SIZE_MAX / sizeof(WCHAR), &len)) return FALSE;
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add(len, (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) return FALSE;
        n = (WCHAR *)mem_alloc(bytes);
        if (!n) return FALSE;
        const WCHAR nul = 0;
        if ((len && !tt_poke_copy_raw(n, src, len * sizeof(WCHAR))) || !tt_poke_copy_raw(n + len, &nul, sizeof(nul))) {
            mem_free(n);
            return FALSE;
        }
    }
    void *old = nullptr;
    if (!tt_peek_ptr(dst, &old) || !tt_poke(dst, n)) {
        mem_free(n);
        return FALSE;
    }
    mem_free(old);
    return TRUE;
}
static WINAPI BOOL tt_Str_SetPtrA(char **dst, const char *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst))) return FALSE;
    char *n = nullptr;
    if (src) {
        size_t len = 0, bytes = 0;
        if (!tt_safe_cstrnlen(src, SIZE_MAX, &len) || !tt::checked_add(len, (size_t)1, &bytes)) return FALSE;
        n = (char *)mem_alloc(bytes);
        if (!n) return FALSE;
        const char nul = 0;
        if ((len && !tt_poke_copy_raw(n, src, len)) || !tt_poke_copy_raw(n + len, &nul, sizeof(nul))) {
            mem_free(n);
            return FALSE;
        }
    }
    void *old = nullptr;
    if (!tt_peek_ptr(dst, &old) || !tt_poke(dst, n)) {
        mem_free(n);
        return FALSE;
    }
    mem_free(old);
    return TRUE;
}
/* Str_GetPtr: copies into a buffer of n characters; returns chars written incl. NUL, or needed
 * length incl. NUL when dst is NULL or n == 0 (Win7+/Win11 26100 also NUL-terminates dst on n == 0) */
static WINAPI int tt_Str_GetPtrW(const WCHAR *src, WCHAR *dst, int n)
{
    const WCHAR nul = 0;
    if (!src) {
        if (dst && n >= 0 && tt_mem_writable(dst, sizeof(WCHAR))) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return 0;
    }
    size_t slen = 0;
    if (!tt_safe_cwcsnlen(src, SIZE_MAX / sizeof(WCHAR), &slen)) {
        if (dst && n >= 0 && tt_mem_writable(dst, sizeof(WCHAR))) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return 0;
    }
    if (!dst) return slen < (size_t)INT_MAX ? (int)slen + 1 : 0;
    if (n == 0) {
        if (tt_mem_writable(dst, sizeof(WCHAR))) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return slen < (size_t)INT_MAX ? (int)slen + 1 : 0;
    }
    if (n < 0) return 0;
    size_t copy = slen < (size_t)(n - 1) ? slen : (size_t)(n - 1);
    if (!tt_mem_writable(dst, (copy + 1) * sizeof(WCHAR))) return 0;
    if (copy && dst != src && !tt_copy_guest(dst, src, copy * sizeof(WCHAR))) return 0;
    if (!tt_poke_copy_raw(dst + copy, &nul, sizeof(nul))) return 0;
    return (int)copy + 1;
}
static WINAPI int tt_Str_GetPtrA(const char *src, char *dst, int n)
{
    const char nul = 0;
    if (!src) {
        if (dst && n >= 0 && tt_mem_writable(dst, 1)) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return 0;
    }
    size_t slen = 0;
    if (!tt_safe_cstrnlen(src, SIZE_MAX, &slen)) {
        if (dst && n >= 0 && tt_mem_writable(dst, 1)) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return 0;
    }
    if (!dst) return slen < (size_t)INT_MAX ? (int)slen + 1 : 0;
    if (n == 0) {
        if (tt_mem_writable(dst, 1)) (void)tt_poke_copy_raw(dst, &nul, sizeof(nul));
        return slen < (size_t)INT_MAX ? (int)slen + 1 : 0;
    }
    if (n < 0) return 0;
    size_t copy = slen < (size_t)(n - 1) ? slen : (size_t)(n - 1);
    if (!tt_mem_writable(dst, copy + 1)) return 0;
    if (copy && dst != src && !tt_copy_guest(dst, src, copy)) return 0;
    if (!tt_poke_copy_raw(dst + copy, &nul, sizeof(nul))) return 0;
    return (int)copy + 1;
}

TT_EXPORTS("comctl32", comctl32_dpa,
    TT_X(Alloc), TT_X(ReAlloc), TT_X(Free), TT_X(GetSize), { "#71", (void *)tt_Alloc }, { "#72", (void *)tt_ReAlloc }, { "#73", (void *)tt_Free },
    { "#74", (void *)tt_GetSize },
    TT_X(DPA_Create), TT_X(DPA_CreateEx), TT_X(DPA_Destroy), TT_X(DPA_Grow), TT_X(DPA_Clone), TT_X(DPA_GetPtr), TT_X(DPA_GetPtrIndex),
    TT_X(DPA_InsertPtr), TT_X(DPA_SetPtr), TT_X(DPA_DeletePtr), TT_X(DPA_DeleteAllPtrs), TT_X(DPA_Sort), TT_X(DPA_Search), TT_X(DPA_EnumCallback),
    TT_X(DPA_DestroyCallback), TT_X(DPA_GetSize), TT_X(DPA_Merge), TT_X(DPA_LoadStream), TT_X(DPA_SaveStream),
    { "#9", (void *)tt_DPA_LoadStream }, { "#10", (void *)tt_DPA_SaveStream }, { "#11", (void *)tt_DPA_Merge },
    { "#328", (void *)tt_DPA_Create }, { "#329", (void *)tt_DPA_Destroy }, { "#330", (void *)tt_DPA_Grow }, { "#331", (void *)tt_DPA_Clone },
    { "#332", (void *)tt_DPA_GetPtr }, { "#333", (void *)tt_DPA_GetPtrIndex }, { "#334", (void *)tt_DPA_InsertPtr }, { "#335", (void *)tt_DPA_SetPtr },
    { "#336", (void *)tt_DPA_DeletePtr }, { "#337", (void *)tt_DPA_DeleteAllPtrs }, { "#338", (void *)tt_DPA_Sort }, { "#339", (void *)tt_DPA_Search },
    { "#340", (void *)tt_DPA_CreateEx }, { "#385", (void *)tt_DPA_EnumCallback }, { "#386", (void *)tt_DPA_DestroyCallback },
    TT_X(DSA_Create), TT_X(DSA_Destroy), TT_X(DSA_GetItem), TT_X(DSA_GetItemPtr), TT_X(DSA_InsertItem), TT_X(DSA_SetItem), TT_X(DSA_DeleteItem),
    TT_X(DSA_DeleteAllItems), TT_X(DSA_EnumCallback), TT_X(DSA_DestroyCallback), TT_X(DSA_Clone), TT_X(DSA_GetSize),
    { "#320", (void *)tt_DSA_Create }, { "#321", (void *)tt_DSA_Destroy }, { "#322", (void *)tt_DSA_GetItem }, { "#323", (void *)tt_DSA_GetItemPtr },
    { "#324", (void *)tt_DSA_InsertItem }, { "#325", (void *)tt_DSA_SetItem }, { "#326", (void *)tt_DSA_DeleteItem }, { "#327", (void *)tt_DSA_DeleteAllItems },
    { "#387", (void *)tt_DSA_EnumCallback }, { "#388", (void *)tt_DSA_DestroyCallback },
    TT_X(Str_SetPtrW), TT_X(Str_SetPtrA), TT_X(Str_GetPtrW), TT_X(Str_GetPtrA), { "#233", (void *)tt_Str_GetPtrA }, { "#234", (void *)tt_Str_SetPtrA },
    { "#235", (void *)tt_Str_GetPtrW }, { "#236", (void *)tt_Str_SetPtrW })
