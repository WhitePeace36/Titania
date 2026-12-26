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
#include "util/unwind_undo.h"
#include "com.h"
#include "merge_sort.h"
#include <algorithm>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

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

bool dpa_reserve(DPA *d, int n)
{
    if (!d || !tt_mem_writable(d, sizeof(*d)) || !d->heap || d->count < 0 || d->max < 0 || d->count > d->max || n < 0)
        return false;
    if (n > (1 << 24)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (n <= d->max) return true;
    int grow = (d->grow > 0 && d->grow <= (1 << 20)) ? d->grow : 8;
    int rem = 0, nmax = 0;
    size_t bytes = 0;
    if (!tt::checked_add(n, grow - 1, &rem)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!tt::checked_mul(rem / grow, grow, &nmax) || nmax < n || nmax > (1 << 24)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!tt::checked_mul((size_t)nmax, sizeof(void *), &bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    void **p = (void **)heap_realloc(d->heap, d->ptrs, bytes);
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    d->ptrs = p; d->max = nmax;
    return true;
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
    return d;
}
static WINAPI DPA *tt_DPA_Create(int grow) { return tt_DPA_CreateEx(grow, nullptr); }
static WINAPI BOOL tt_DPA_Destroy(DPA *d) { if (!d) return TRUE; HANDLE h = d->heap; heap_free(h, d->ptrs); heap_free(h, d); return TRUE; }
static WINAPI BOOL tt_DPA_Grow(DPA *d, int grow)
{
    if (!d || !tt_mem_writable(d, sizeof(*d)) || grow < 0) return FALSE;
    if (grow > d->max) {
        if (!dpa_reserve(d, grow)) return FALSE;
        if (d->grow < 256) {
            int g = d->grow * 2;
            d->grow = g > 256 ? 256 : g;
        }
    }
    return TRUE;
}
static WINAPI void *tt_DPA_GetPtr(DPA *d, INT_PTR i) { return d && i >= 0 && i < d->count ? d->ptrs[i] : nullptr; }
static WINAPI int tt_DPA_GetPtrIndex(DPA *d, const void *p)
{
    if (!d) return -1;
    for (int i = 0; i < d->count; i++) if (d->ptrs[i] == p) return i;
    return -1;
}
static WINAPI BOOL tt_DPA_SetPtr(DPA *d, int i, void *p)
{
    if (!d || !tt_mem_writable(d, sizeof(*d)) || i < 0 || i == INT_MAX || i >= (1 << 24)) return FALSE;
    if (d->count < 0 || d->max < 0) return FALSE;
    if (i >= d->count) {   /* grows the array, the gap is zeroed */
        if (!dpa_reserve(d, i + 1)) return FALSE;
        for (int k = d->count; k < i; k++) d->ptrs[k] = nullptr;
        d->count = i + 1;
    }
    d->ptrs[i] = p;
    return TRUE;
}
static WINAPI int tt_DPA_InsertPtr(DPA *d, int i, void *p)
{
    if (!d || i < 0 || d->count == INT_MAX) return -1;
    if (i > d->count) i = d->count;
    if (!dpa_reserve(d, d->count + 1)) return -1;
    memmove(d->ptrs + i + 1, d->ptrs + i, (size_t)(d->count - i) * sizeof(void *));
    d->ptrs[i] = p; d->count++;
    return i;
}
static WINAPI void *tt_DPA_DeletePtr(DPA *d, int i)
{
    if (!d || i < 0 || i >= d->count) return nullptr;
    void *p = d->ptrs[i];
    memmove(d->ptrs + i, d->ptrs + i + 1, (size_t)(d->count - i - 1) * sizeof(void *));
    d->count--;
    return p;
}
static WINAPI BOOL tt_DPA_DeleteAllPtrs(DPA *d) { if (!d) return FALSE; d->count = 0; return TRUE; }
static WINAPI DPA *tt_DPA_Clone(DPA *src, DPA *dst)
{
    if (!src) return nullptr;
    bool owned = !dst;
    if (owned) { dst = tt_DPA_CreateEx(src->grow, src->heap); if (!dst) return nullptr; }
    if (!dpa_reserve(dst, src->count)) { if (owned) tt_DPA_Destroy(dst); return nullptr; }
    if (src->count) memcpy(dst->ptrs, src->ptrs, (size_t)src->count * sizeof(void *));
    dst->count = src->count;
    return dst;
}
/* a stable sort, as Windows' merge sort */
static WINAPI BOOL tt_DPA_Sort(DPA *d, dpa_compare_t cmp, LPARAM lp)
{
    if (!d || !cmp || !tt_code_callable((const void *)cmp) || d->count < 0) return FALSE;
    if (d->count <= 1) return TRUE;
    if (!d->ptrs || d->count > (1 << 24)) return FALSE;
    return tt::merge_sort(d->ptrs, (size_t)d->count, [&](void *a, void *b) {
        tt::AppCall app;
        return cmp(a, b, lp) < 0;
    }) ? TRUE : FALSE;
}
static WINAPI int tt_DPA_Search(DPA *d, void *find, int start, dpa_compare_t cmp, LPARAM lp, UINT opts)
{
    if (!d || !cmp || !tt_code_callable((const void *)cmp) || !find || d->count < 0 || (d->count > 0 && !d->ptrs)) return -1;
    if (opts & 1 /* DPAS_SORTED */) {
        int l = 0, r = d->count - 1;
        while (r >= l) {
            int x = l + (r - l) / 2, n;
            { tt::AppCall app; n = cmp(find, d->ptrs[x], lp); }
            if (n == 0) {
                while (x > 0) {
                    int prev;
                    { tt::AppCall app; prev = cmp(find, d->ptrs[x - 1], lp); }
                    if (prev != 0) break;
                    x--;
                }
                return x;
            }
            if (n < 0) r = x - 1; else l = x + 1;
        }
        if (opts & (2 | 4) /* DPAS_INSERTBEFORE | DPAS_INSERTAFTER */) return l;
        return -1;
    }
    if (start < -1) return -1;
    for (int i = start < 0 ? 0 : start; i < d->count; i++) {
        int n;
        { tt::AppCall app; n = cmp(find, d->ptrs[i], lp); }
        if (n == 0) return i;
    }
    return -1;
}
static WINAPI void tt_DPA_EnumCallback(DPA *d, enum_t f, void *data)
{
    if (!d || !f || !tt_code_callable((const void *)f) || d->count <= 0 || !d->ptrs) return;
    for (int i = 0; i < d->count; i++) {
        int cont;
        { tt::AppCall app; cont = f(d->ptrs[i], data); }
        if (!cont) return;
    }
}
static WINAPI void tt_DPA_DestroyCallback(DPA *d, enum_t f, void *data)
{
    if (!d) return;
    if (f && tt_code_callable((const void *)f)) tt_DPA_EnumCallback(d, f, data);
    tt_DPA_Destroy(d);
}
static WINAPI ULONGLONG tt_DPA_GetSize(DPA *d) { return d ? sizeof *d + (ULONGLONG)d->max * sizeof(void *) : 0; }
/* DPA_Merge: both arrays sorted by cmp (DPAM_SORTED: already); items of 2 not in 1 are inserted
 * (DPAM_UNION) or items of 1 not in 2 deleted (DPAM_INTERSECT); matching ones are merged */
static WINAPI BOOL tt_DPA_Merge(DPA *d1, DPA *d2, DWORD flags, dpa_compare_t cmp, merge_t merge, LPARAM lp)
{
    enum { DPAM_SORTED = 1, DPAM_NORMAL = 2, DPAM_UNION = 4, DPAM_INTERSECT = 8 };
    enum { DPAMM_MERGE = 1, DPAMM_DELETE = 2, DPAMM_INSERT = 3 };
    if (!d1 || !d2 || !cmp || !merge || !tt_code_callable((const void *)cmp) || !tt_code_callable((const void *)merge) ||
        d1->count < 0 || d2->count < 0 ||
        (d1->count > 0 && !d1->ptrs) || (d2->count > 0 && !d2->ptrs)) return FALSE;
    if (!(flags & DPAM_SORTED)) {
        if (!tt_DPA_Sort(d1, cmp, lp) || !tt_DPA_Sort(d2, cmp, lp)) return FALSE;
    }
    int i = d1->count - 1, j = d2->count - 1;
    while (i >= 0 || j >= 0) {   /* from the ends, so insertions do not move what is still to come */
        int n;
        if (i < 0) n = -1;
        else if (j < 0) n = 1;
        else { tt::AppCall app; n = cmp(d1->ptrs[i], d2->ptrs[j], lp); }
        if (n == 0) {
            void *m;
            { tt::AppCall app; m = merge(DPAMM_MERGE, d1->ptrs[i], d2->ptrs[j], lp); }
            if (m) d1->ptrs[i] = m;
            i--; j--;
        } else if (n > 0) {   /* only in 1 */
            if (flags & DPAM_INTERSECT) {
                void *p = tt_DPA_DeletePtr(d1, i);
                { tt::AppCall app; merge(DPAMM_DELETE, p, nullptr, lp); }
            }
            i--;
        } else {              /* only in 2 */
            if (flags & DPAM_UNION) {
                void *p;
                { tt::AppCall app; p = merge(DPAMM_INSERT, d2->ptrs[j], nullptr, lp); }
                if (p) tt_DPA_InsertPtr(d1, i + 1, p);
            }
            j--;
        }
    }
    return TRUE;
}

static bool snapshot_dpa_stream_vtbl(void *pstream, dpa_IStreamVtbl *out)
{
    if (!pstream || !tt_mem_readable(pstream, sizeof(void *))) return false;
    const dpa_IStreamVtbl *lpVtbl = nullptr;
    memcpy(&lpVtbl, pstream, sizeof lpVtbl);
    if (!lpVtbl || !tt_mem_readable(lpVtbl, sizeof *out)) return false;
    dpa_IStreamVtbl v{};
    memcpy(&v, lpVtbl, sizeof v);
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
    if (!tt_mem_writable(phdpa, sizeof *phdpa) || !tt_code_callable((const void *)pfn)) return E_INVALIDARG;
    *phdpa = nullptr;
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
    if (hdr.dwItems > 0 && !dpa_reserve(d, (int)hdr.dwItems)) {
        tt_DPA_Destroy(d);
        { tt::AppCall app; vtbl.Seek(stm, (int64_t)start_pos, 0 /* STREAM_SEEK_SET */, nullptr); }
        return E_OUTOFMEMORY;
    }

    tt::UnwindUndo dpa_undo(d, [](void *p) { tt_DPA_Destroy((DPA *)p); });
    int count = d->count;
    void **ptrs = d->ptrs;
    HRESULT res = S_OK;
    for (DWORD i = 0; i < hdr.dwItems; i++) {
        DPASTREAMINFO_ info = { count, nullptr };
        HRESULT cb_hr;
        { tt::AppCall app; cb_hr = pfn(&info, pstream, inst); }
        if (cb_hr == S_OK) {
            ptrs[count++] = info.pvItem;
            d->count = count;
        } else if (cb_hr == S_FALSE) {
            res = S_FALSE;
        } else {
            res = S_FALSE;
            break;
        }
    }
    dpa_undo.end();
    *phdpa = d;
    return res;
}

static WINAPI HRESULT tt_DPA_SaveStream(DPA *d, dpa_stream_t pfn, void *pstream, void *inst)
{
    if (!d || !pfn || !pstream) return E_INVALIDARG;
    if (!tt_mem_readable(d, sizeof *d) || !tt_code_callable((const void *)pfn)) return E_INVALIDARG;
    DPA dsnap{};
    memcpy(&dsnap, d, sizeof dsnap);
    int cnt = dsnap.count;
    void **ptrs = dsnap.ptrs;
    size_t bytes = 0;
    if (cnt < 0 || (cnt > 0 && (!ptrs || !tt::checked_mul((size_t)cnt, sizeof(void *), &bytes) ||
        !tt_mem_readable(ptrs, bytes))))
        return E_INVALIDARG;
    if (cnt > (1 << 24)) return E_OUTOFMEMORY;
    dpa_IStreamVtbl vtbl{};
    if (!snapshot_dpa_stream_vtbl(pstream, &vtbl)) return E_INVALIDARG;
    dpa_IStream *stm = (dpa_IStream *)pstream;

    void **items = nullptr;
    if (cnt > 0) {
        items = (void **)malloc(bytes);
        if (!items) return E_OUTOFMEMORY;
        if (!tt_peek_copy(items, ptrs, bytes)) { free(items); return E_INVALIDARG; }
    }
    struct FreeGuard { void *p; ~FreeGuard() { free(p); } } items_guard{ items };
    tt::UnwindUndo items_undo(items, free, true);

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
    return d;
}
static WINAPI BOOL tt_DSA_Destroy(DSA *d) { if (!d) return TRUE; mem_free(d->data); mem_free(d); return TRUE; }
static WINAPI void *tt_DSA_GetItemPtr(DSA *d, int i) { return d && i >= 0 && i < d->count ? (BYTE *)d->data + (size_t)i * d->item_size : nullptr; }
static WINAPI BOOL tt_DSA_GetItem(DSA *d, int i, void *dst)
{
    if (!d || !dst) return FALSE;
    void *p = tt_DSA_GetItemPtr(d, i);
    if (!p) return FALSE;
    memmove(dst, p, (size_t)d->item_size);
    return TRUE;
}
static bool dsa_reserve(DSA *d, int n)
{
    if (n < 0 || d->item_size <= 0) return false;
    if (n <= d->max) return true;
    int grow = d->grow > 0 ? d->grow : 1;
    int rem = 0, nmax = 0;
    size_t bytes = 0;
    if (!tt::checked_add(n, grow - 1, &rem)) return false;
    if (!tt::checked_mul(rem / grow, grow, &nmax) || nmax < n) return false;
    if (!tt::checked_mul((size_t)nmax, (size_t)d->item_size, &bytes)) return false;
    void *p = mem_realloc(d->data, bytes);
    if (!p) return false;
    d->data = p; d->max = nmax;
    return true;
}
static WINAPI BOOL tt_DSA_SetItem(DSA *d, int i, void *src)
{
    if (!d || i < 0 || i == INT_MAX || !src) return FALSE;
    if (i >= d->count) {
        if (!dsa_reserve(d, i + 1)) return FALSE;
        if (i > d->count) memset((BYTE *)d->data + (size_t)d->count * d->item_size, 0, (size_t)(i - d->count) * d->item_size);
        d->count = i + 1;
    }
    memmove((BYTE *)d->data + (size_t)i * d->item_size, src, (size_t)d->item_size);
    return TRUE;
}
static WINAPI int tt_DSA_InsertItem(DSA *d, int i, void *src)
{
    if (!d || i < 0 || d->count == INT_MAX) return -1;
    if (i > d->count) i = d->count;
    if (!dsa_reserve(d, d->count + 1)) return -1;
    BYTE *at = (BYTE *)d->data + (size_t)i * d->item_size;
    memmove(at + d->item_size, at, (size_t)(d->count - i) * d->item_size);
    if (src) memmove(at, src, (size_t)d->item_size); else memset(at, 0, (size_t)d->item_size);
    d->count++;
    return i;
}
static WINAPI BOOL tt_DSA_DeleteItem(DSA *d, int i)
{
    if (!d || i < 0 || i >= d->count) return FALSE;
    BYTE *at = (BYTE *)d->data + (size_t)i * d->item_size;
    memmove(at, at + d->item_size, (size_t)(d->count - i - 1) * d->item_size);
    d->count--;
    return TRUE;
}
static WINAPI BOOL tt_DSA_DeleteAllItems(DSA *d) { if (!d) return FALSE; d->count = 0; return TRUE; }
static WINAPI void tt_DSA_EnumCallback(DSA *d, enum_t f, void *data)
{
    if (!d || !f || !tt_code_callable((const void *)f) || d->count <= 0 || !d->data) return;
    for (int i = 0; i < d->count; i++) {
        int cont;
        { tt::AppCall app; cont = f((BYTE *)d->data + (size_t)i * d->item_size, data); }
        if (!cont) return;
    }
}
static WINAPI void tt_DSA_DestroyCallback(DSA *d, enum_t f, void *data)
{
    if (!d) return;
    if (f && tt_code_callable((const void *)f)) tt_DSA_EnumCallback(d, f, data);
    tt_DSA_Destroy(d);
}
static WINAPI DSA *tt_DSA_Clone(DSA *d)
{
    if (!d) return nullptr;
    DSA *c = tt_DSA_Create(d->item_size, d->grow);
    if (!c || !dsa_reserve(c, d->count)) { tt_DSA_Destroy(c); return nullptr; }
    if (d->count > 0 && d->data) memcpy(c->data, d->data, (size_t)d->count * (size_t)d->item_size);
    c->count = d->count;
    return c;
}
static WINAPI ULONGLONG tt_DSA_GetSize(DSA *d) { return d ? sizeof *d + (ULONGLONG)d->max * d->item_size : 0; }

/* ---- strings: Str_SetPtr replaces *dst with a copy (NULL frees it) ---- */
static WINAPI BOOL tt_Str_SetPtrW(WCHAR **dst, const WCHAR *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst))) return FALSE;
    WCHAR *n = nullptr;
    if (src) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(src, 0x1000000, &len)) return FALSE;
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add(len, (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) return FALSE;
        n = (WCHAR *)mem_alloc(bytes);
        if (!n) return FALSE;
        memcpy(n, src, bytes);
    }
    mem_free(*dst);
    *dst = n;
    return TRUE;
}
static WINAPI BOOL tt_Str_SetPtrA(char **dst, const char *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst))) return FALSE;
    char *n = nullptr;
    if (src) {
        size_t len = 0, bytes = 0;
        if (!tt_safe_cstrnlen(src, 0x1000000, &len) || !tt::checked_add(len, (size_t)1, &bytes)) return FALSE;
        n = (char *)mem_alloc(bytes);
        if (!n) return FALSE;
        memcpy(n, src, bytes);
    }
    mem_free(*dst);
    *dst = n;
    return TRUE;
}
/* Str_GetPtr: copies into a buffer of n characters; returns chars written incl. NUL, or needed
 * length incl. NUL when dst is NULL or n == 0 (Win7+/Win11 26100 also NUL-terminates dst on n == 0) */
static WINAPI int tt_Str_GetPtrW(const WCHAR *src, WCHAR *dst, int n)
{
    if (!src) {
        if (dst && n >= 0 && tt_mem_writable(dst, sizeof(WCHAR))) dst[0] = 0;
        return 0;
    }
    size_t slen = 0;
    if (!tt_safe_wcsnlen(src, 0x1000000, &slen)) {
        if (dst && n >= 0 && tt_mem_writable(dst, sizeof(WCHAR))) dst[0] = 0;
        return 0;
    }
    if (!dst) return (int)slen + 1;
    if (n == 0) {
        if (tt_mem_writable(dst, sizeof(WCHAR))) dst[0] = 0;
        return (int)slen + 1;
    }
    if (n < 0) return 0;
    size_t copy = slen < (size_t)(n - 1) ? slen : (size_t)(n - 1);
    if (!tt_mem_writable(dst, (copy + 1) * sizeof(WCHAR))) return 0;
    if (copy) memcpy(dst, src, copy * sizeof(WCHAR));
    dst[copy] = 0;
    return (int)copy + 1;
}
static WINAPI int tt_Str_GetPtrA(const char *src, char *dst, int n)
{
    if (!src) {
        if (dst && n >= 0 && tt_mem_writable(dst, 1)) dst[0] = 0;
        return 0;
    }
    size_t slen = 0;
    if (!tt_safe_cstrnlen(src, 0x1000000, &slen)) {
        if (dst && n >= 0 && tt_mem_writable(dst, 1)) dst[0] = 0;
        return 0;
    }
    if (!dst) return (int)slen + 1;
    if (n == 0) {
        if (tt_mem_writable(dst, 1)) dst[0] = 0;
        return (int)slen + 1;
    }
    if (n < 0) return 0;
    size_t copy = slen < (size_t)(n - 1) ? slen : (size_t)(n - 1);
    if (!tt_mem_writable(dst, copy + 1)) return 0;
    if (copy) memcpy(dst, src, copy);
    dst[copy] = 0;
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
