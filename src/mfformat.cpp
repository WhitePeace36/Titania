/*
 * Media Foundation helpers without objects of their own (mfplat, and evr's copies): attribute stores as
 * blobs, wrapped media types, the uncompressed video formats (strides, plane and image sizes), frame
 * rates, DXGI <-> D3D9 formats, MFVIDEOFORMAT and VIDEOINFOHEADER(2) <-> media types, the platform heap.
 */
#include "mf.h"
#include "util/nested_suspend.h"
#include "mf_attr.h"
#include "mf_d3d.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/dib.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <memory>
#include <pthread.h>
#include <vector>

extern HRESULT tt_mf_create_video_sample(IMFSample_ **out);
extern HRESULT tt_mf_create_surface_video_sample(IMFSample_ **out);
extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
extern WINAPI void tt_heap_free_ms(void *p);

using namespace tt_mfattr;

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

namespace {
/* 0-spill futex lock for hot WINAPI methods (mirrors DsLock / AudioClient::ClientLock) */
struct MfLock {
    uint32_t w = 0;
    static WINAPI __attribute__((noinline, cold)) void lock_slow(uint32_t *lk)
    {
        for (int spin = 0; spin < 40; spin++) {
            uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
            if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            __builtin_ia32_pause();
        }
        for (;;) {
            if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)lk;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            tt_promote_nested_suspend();
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 2u)
                tt_futex_wait(lk, 2u, NULL);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    static WINAPI __attribute__((noinline, cold)) void unlock_wake(uint32_t *lk) { tt_futex_wake(lk, 1); }
    static WINAPI __attribute__((noinline, cold)) void nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
    __attribute__((always_inline)) void lock()
    {
        tt_nosuspend_enter();
        uint32_t z = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(&w);
    }
    __attribute__((always_inline)) void unlock()
    {
        if (__builtin_expect(__atomic_exchange_n(&w, 0u, __ATOMIC_RELEASE) != 1u, 0))
            unlock_wake(&w);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (--tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                nosuspend_leave_slow();
        }
    }
};
struct MfGuard {
    MfLock *l;
    __attribute__((always_inline)) explicit MfGuard(MfLock &m) : l(&m) { l->lock(); }
    __attribute__((always_inline)) void unlock() { if (l) { l->unlock(); l = nullptr; } }
    __attribute__((always_inline)) ~MfGuard() { if (l) l->unlock(); }
    MfGuard(const MfGuard &) = delete;
    MfGuard &operator=(const MfGuard &) = delete;
};

static WINAPI __attribute__((noinline, cold)) ULONG agg_addref_outer_ms(tt::IUnknown *outer)
{
    if (!tt::com_outer_slot_ok(outer, 1)) return 0;
    tt::AppCall app;
    return outer->AddRef();
}
static WINAPI __attribute__((noinline, cold)) ULONG agg_release_outer_ms(tt::IUnknown *outer)
{
    if (!tt::com_outer_slot_ok(outer, 2)) return 0;
    tt::AppCall app;
    return outer->Release();
}
static WINAPI __attribute__((noinline, cold)) bool mf_mem_writable_ms(void *p, size_t n)
{
    return p && tt_mem_writable(p, n);
}
static void TT_NOSP unwind_unlock_attrs(void *p)
{
    if (p && !tt_unwind_ending) { tt::AppCall app; ((IMFAttributes_ *)p)->UnlockStore(); }
}

static HRESULT mf_get_u32(IMFAttributes_ *a, const GUID &k, UINT *v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT32(sg, v);
}
static HRESULT mf_get_u64(IMFAttributes_ *a, const GUID &k, ULONGLONG *v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT64(sg, v);
}
static HRESULT mf_get_guid(IMFAttributes_ *a, const GUID &k, GUID *v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetGUID(sg, v);
}
static HRESULT mf_get_blob_size(IMFAttributes_ *a, const GUID &k, UINT *v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetBlobSize(sg, v);
}
static HRESULT mf_get_blob(IMFAttributes_ *a, const GUID &k, BYTE *buf, UINT sz, UINT *out_sz = nullptr)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetBlob(sg, buf, sz, out_sz);
}
static HRESULT mf_set_u64(IMFAttributes_ *a, const GUID &k, ULONGLONG v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetUINT64(sg, v);
}
static HRESULT mf_set_blob_raw(IMFAttributes_ *a, const GUID &k, const BYTE *buf, UINT sz)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetBlob(sg, buf, sz);
}
static HRESULT mf_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return u->QueryInterface(sg, out);
}
}

/* ================================================================== attribute blobs */

/* Windows' layout: a header ('IMFA', item count), one 32-byte item per attribute (key, type, then the
 * value or, for GUIDs, strings and blobs, size and offset of the data, which fills the blob from its end
 * backwards). IUnknown attributes are counted in the size but not written. */
namespace {
constexpr DWORD BLOB_MAGIC = 0x494d4641;
constexpr UINT BLOB_HEADER = 8, BLOB_ITEM = 32;

/* the data an item carries after its header (GUID, string with NUL, blob), 0 for the rest */
uint64_t item_data_size(IMFAttributes_ *a, const GUID &key, DWORD vt)
{
    UINT n = 0;
    HRESULT hr;
    switch (vt) {
    case T_GUID: return sizeof(GUID);
    case T_STRING:
        { tt::AppCall app; hr = a->GetStringLength(key, &n); }
        if (hr < 0) return 0;
        return ((uint64_t)n + 1u) * 2u;
    case T_BLOB:
        { tt::AppCall app; hr = a->GetBlobSize(key, &n); }
        if (hr < 0) return 0;
        return n;
    }
    return 0;
}
}   /* namespace */

static HRESULT blob_size_locked(IMFAttributes_ *a, UINT *size)
{
    UINT count = 0;
    HRESULT hr;
    { tt::AppCall app; hr = a->GetCount(&count); }
    uint64_t total = BLOB_HEADER;   /* 64-bit: a huge store must not wrap the UINT size */
    for (UINT i = 0; i < count && hr >= 0; i++) {
        GUID key = {}; DWORD vt = 0;
        { tt::AppCall app; hr = a->GetItemByIndex(i, &key, nullptr); }
        if (hr < 0) break;
        { tt::AppCall app; a->GetItemType(key, &vt); }
        total += BLOB_ITEM + item_data_size(a, key, vt);
        if (total > 0xFFFFFFFFu) { hr = (HRESULT)0x80070216; break; }
    }
    *size = (UINT)total;
    return hr;
}

static WINAPI HRESULT tt_MFGetAttributesAsBlobSize(IMFAttributes_ *a, UINT *size)
{
    if (!a || !size || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
    if (!tt_probe_com_iface(a, 33, true)) return E_INVALIDARG;
    tt::UnwindUndo unlock_undo((void *)nullptr, unwind_unlock_attrs);
    HRESULT hr;
    { tt::AppCall app; hr = a->LockStore(); }
    if (hr < 0) return hr;
    unlock_undo.held(a);
    UINT local_size = 0;
    hr = blob_size_locked(a, &local_size);
    unlock_undo.end();
    { tt::AppCall app; a->UnlockStore(); }
    if (!tt_poke_copy(size, &local_size, sizeof(local_size))) return E_POINTER;
    return hr;
}

static WINAPI HRESULT tt_MFGetAttributesAsBlob(IMFAttributes_ *a, BYTE *buf, UINT size)
{
    if (!a) return E_POINTER;
    if (!tt_probe_com_iface(a, 33, true)) return E_INVALIDARG;
    tt::UnwindUndo unlock_undo((void *)nullptr, unwind_unlock_attrs);
    tt::UnwindUndo out_undo((void *)nullptr, [](void *p) { free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = a->LockStore(); }
    if (hr < 0) return hr;
    unlock_undo.held(a);
    UINT need = 0, count = 0, written = 0;
    hr = blob_size_locked(a, &need);
    if (hr >= 0 && need > size) hr = MF_E_BUFFERTOOSMALL;
    if (hr >= 0 && (!buf || !tt_mem_writable(buf, need))) hr = E_POINTER;
    BYTE *out = nullptr;
    if (hr >= 0) {
        out = (BYTE *)calloc(1, need);
        if (!out) hr = E_OUTOFMEMORY;
        else out_undo.held(out);
    }
    if (hr >= 0) { tt::AppCall app; hr = a->GetCount(&count); }
    BYTE *item = out ? out + BLOB_HEADER : nullptr;
    UINT tail = need;   /* data blocks grow down from the end of the blob */
    for (UINT i = 0; i < count && hr >= 0; i++) {
        GUID key = {}; PROPVARIANT pv = {};
        { tt::AppCall app; hr = a->GetItemByIndex(i, &key, &pv); }
        if (hr < 0) break;
        ULONGLONG type = pv.vt;
        BYTE value[8] = {};
        const void *data = nullptr;
        uint64_t len64 = 0;
        bool has_data = false;
        switch (pv.vt) {
        case T_UINT32: memcpy(value, &pv.ulVal, 4); break;
        case T_UINT64: memcpy(value, &pv.uhVal, 8); break;
        case T_DOUBLE: memcpy(value, &pv.dblVal, 8); break;
        case T_GUID:
            if (!pv.puuid || !tt_mem_readable(pv.puuid, sizeof(GUID))) { hr = E_INVALIDARG; break; }
            data = pv.puuid; len64 = sizeof(GUID); has_data = true;
            break;
        case T_STRING: {
            if (!pv.pwszVal) { hr = E_INVALIDARG; break; }
            size_t slen = 0, max_ch = need / 2;
            if (!tt_safe_wcsnlen(pv.pwszVal, max_ch, &slen)) { hr = E_INVALIDARG; break; }
            if (slen >= max_ch) { hr = MF_E_BUFFERTOOSMALL; break; }
            data = pv.pwszVal; len64 = ((uint64_t)slen + 1u) * 2u; has_data = true;
            break;
        }
        case T_BLOB:
            if (pv.blob.cbSize && (!pv.blob.pBlobData || !tt_mem_readable(pv.blob.pBlobData, pv.blob.cbSize))) {
                hr = E_INVALIDARG; break;
            }
            data = pv.blob.pBlobData; len64 = pv.blob.cbSize; has_data = true;
            break;
        default: { tt::AppCall app; prop_clear(&pv); } continue;   /* IUnknown: not serialised */
        }
        if (hr < 0) { { tt::AppCall app; prop_clear(&pv); } break; }
        size_t used = (size_t)(item - out);
        if (used > tail || tail - used < BLOB_ITEM) {
            { tt::AppCall app; prop_clear(&pv); }
            hr = MF_E_BUFFERTOOSMALL;
            break;
        }
        if (has_data) {
            /* a foreign store may disagree with the sizes counted above: never write below the items */
            if (len64 > tail || (size_t)tail - (size_t)len64 < used + BLOB_ITEM) {
                { tt::AppCall app; prop_clear(&pv); }
                hr = MF_E_BUFFERTOOSMALL;
                break;
            }
            UINT len32 = (UINT)len64;
            tail -= len32;
            if (len32) memcpy(out + tail, data, len32);
            memcpy(value, &len32, 4); memcpy(value + 4, &tail, 4);
        }
        memcpy(item, &key, 16); memcpy(item + 16, &type, 8); memcpy(item + 24, value, 8);
        item += BLOB_ITEM;
        written++;
        { tt::AppCall app; prop_clear(&pv); }
    }
    if (out) { memcpy(out, &BLOB_MAGIC, 4); memcpy(out + 4, &written, 4); }
    unlock_undo.end();
    { tt::AppCall app; a->UnlockStore(); }
    if (hr >= 0 && out && !tt_poke_copy(buf, out, need)) hr = E_POINTER;
    out_undo.end();
    free(out);
    return hr < 0 ? hr : S_OK;
}

static WINAPI HRESULT tt_MFInitAttributesFromBlob(IMFAttributes_ *dest, const BYTE *buf, UINT size)
{
    if (!dest || !buf) return E_POINTER;
    if (!tt_probe_com_iface(dest, 33, true)) return E_INVALIDARG;
    if (size < BLOB_HEADER) return E_INVALIDARG;
    if (!tt_mem_readable(buf, size)) return E_POINTER;
    tt::TryBuf snap_buf;
    if (!snap_buf.resize(size)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap_buf.data(), buf, size)) return E_POINTER;
    const BYTE *sb = (const BYTE *)snap_buf.data();
    DWORD magic, count;
    memcpy(&magic, sb, 4); memcpy(&count, sb + 4, 4);
    if (magic != BLOB_MAGIC) return E_UNEXPECTED_;
    IMFAttributes_ *tmp = nullptr;
    HRESULT hr = tt_mf_create_attributes(&tmp);
    if (hr < 0) return hr;
    tt::UnwindUndo tmp_undo(tmp, [](void *p) { if (p && !tt_unwind_ending) ((IMFAttributes_ *)p)->Release(); });
    const BYTE *item = sb + BLOB_HEADER;
    for (DWORD i = 0; i < count && hr >= 0; i++, item += BLOB_ITEM) {
        if ((size_t)(item - sb) + BLOB_ITEM > size) { hr = E_INVALIDARG; break; }
        GUID key; ULONGLONG type; UINT u32, len, off; ULONGLONG u64; double d;
        memcpy(&key, item, 16); memcpy(&type, item + 16, 8);
        memcpy(&u32, item + 24, 4); memcpy(&u64, item + 24, 8); memcpy(&d, item + 24, 8);
        len = u32; memcpy(&off, item + 28, 4);
        bool in_range = (ULONGLONG)off + len <= size;
        hr = E_UNEXPECTED_;
        switch (type) {
        case T_UINT32: hr = tmp->SetUINT32(key, u32); break;
        case T_UINT64: hr = tmp->SetUINT64(key, u64); break;
        case T_DOUBLE: hr = tmp->SetDouble(key, d); break;
        case T_GUID: if (len == sizeof(GUID) && in_range) { GUID g; memcpy(&g, sb + off, 16); hr = tmp->SetGUID(key, g); } break;
        case T_STRING:
            if (len >= 2 && !(len & 1) && in_range) {
                tt::TryBuf s;
                static const WCHAR nul = 0;
                if (!s.append(sb + off, len) || !s.append(&nul, sizeof(nul))) { hr = E_OUTOFMEMORY; break; }
                hr = tmp->SetString(key, (const WCHAR *)s.data());
            }
            break;
        case T_BLOB:   /* an empty blob is legal and round-trips */
            if (!len) { static const BYTE none = 0; hr = tmp->SetBlob(key, &none, 0); }
            else if (in_range) hr = tmp->SetBlob(key, sb + off, len);
            break;
        }
    }
    if (hr >= 0) { tt::AppCall app; dest->DeleteAllItems(); hr = tmp->CopyAllItems(dest); }
    tmp_undo.end();
    tmp->Release();
    return hr;
}

/* ================================================================== wrapped media types */


static WINAPI HRESULT tt_MFWrapMediaType(IMFMediaType_ *orig, const GUID *major, const GUID *sub, IMFMediaType_ **out)
{
    GUID major_g{}, sub_g{};
    if (!orig || !major || !sub || !out || !tt_mem_writable(out, sizeof(*out)) ||
        !tt_peek_copy(&major_g, major, sizeof(major_g)) || !tt_peek_copy(&sub_g, sub, sizeof(sub_g)))
        return E_POINTER;
    if (!tt_probe_com_iface(orig, 33, true)) return E_INVALIDARG;
    UINT size = 0;
    HRESULT hr = tt_MFGetAttributesAsBlobSize(orig, &size);
    if (hr < 0) return hr;
    BYTE *blob = (BYTE *)malloc(size ? size : 1);
    if (!blob) return E_OUTOFMEMORY;
    tt::UnwindUndo blob_undo(blob, [](void *p) { free(p); });
    hr = tt_MFGetAttributesAsBlob(orig, blob, size);
    if (hr < 0) { blob_undo.end(); free(blob); return hr; }
    IMFMediaType_ *t = nullptr;
    if ((hr = tt_mf_create_media_type(&t)) >= 0) {
        if ((hr = t->SetGUID(MF_MT_MAJOR_TYPE, major_g)) >= 0 && (hr = t->SetGUID(MF_MT_SUBTYPE, sub_g)) >= 0)
            hr = t->SetBlob(MF_MT_WRAPPED_TYPE, blob, size);
        if (hr < 0) { t->Release(); t = nullptr; }
    }
    blob_undo.end();
    free(blob);
    if (hr < 0) return hr;
    if (!tt_probe_poke_copy(out, &t, sizeof(t))) { t->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MFUnwrapMediaType(IMFMediaType_ *wrapper, IMFMediaType_ **out)
{
    if (!wrapper || !out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_probe_com_iface(wrapper, 33, true)) return E_INVALIDARG;
    BYTE *blob = nullptr; UINT size = 0;
    tt::StackGuid sg_wt(MF_MT_WRAPPED_TYPE);
    if (!sg_wt) return E_OUTOFMEMORY;
    HRESULT hr;
    { tt::AppCall app; hr = wrapper->GetAllocatedBlob(sg_wt, &blob, &size); }
    if (hr < 0) return hr;
    if (size && (!blob || !tt_mem_readable(blob, size))) {
        if (blob) tt_CoTaskMemFree(blob);
        return E_INVALIDARG;
    }
    IMFMediaType_ *t = nullptr;
    if ((hr = tt_mf_create_media_type(&t)) >= 0) {
        hr = tt_MFInitAttributesFromBlob(t, blob, size);
        if (hr < 0) { t->Release(); t = nullptr; }
    }
    if (blob) tt_CoTaskMemFree(blob);
    if (hr >= 0 && !tt_probe_poke_copy(out, &t, sizeof(t))) { t->Release(); return E_POINTER; }
    return hr;
}

/* every item of the partial type is in the full one with the same value (MF_ATTRIBUTES_MATCH_OUR_ITEMS) */
static WINAPI BOOL tt_MFCompareFullToPartialMediaType(IMFMediaType_ *full, IMFMediaType_ *partial)
{
    if (!full || !partial) return FALSE;
    if (!tt_probe_com_iface(full, 33, true) || !tt_probe_com_iface(partial, 34, true)) return FALSE;
    GUID major;
    BOOL eq = FALSE;
    HRESULT hr;
    { tt::AppCall app; hr = partial->GetMajorType(&major); }
    if (hr < 0) return FALSE;
    { tt::AppCall app; hr = partial->Compare(full, 0 /* MF_ATTRIBUTES_MATCH_OUR_ITEMS */, &eq); }
    if (hr < 0) return FALSE;
    return eq;
}

/* ================================================================== uncompressed video formats */

namespace {
/* MFVideoFormat_* subtypes are {fourcc or D3DFORMAT}-0000-0010-8000-00AA00389B71 */
const BYTE MF_BASE_TAIL[10] = { 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38 };
constexpr DWORD fcc(char a, char b, char c, char d) { return (DWORD)(BYTE)a | (DWORD)(BYTE)b << 8 | (DWORD)(BYTE)c << 16 | (DWORD)(BYTE)d << 24; }
enum : DWORD { D3DFMT_R8G8B8 = 20, D3DFMT_A8R8G8B8, D3DFMT_X8R8G8B8, D3DFMT_R5G6B5, D3DFMT_X1R5G5B5, D3DFMT_A1R5G5B5,
               D3DFMT_A4R4G4B4, D3DFMT_A2B10G10R10 = 31, D3DFMT_A8B8G8R8, D3DFMT_A2R10G10B10 = 35, D3DFMT_A16B16G16R16,
               D3DFMT_G16R16 = 34, D3DFMT_A8P8 = 40, D3DFMT_P8, D3DFMT_L8 = 50, D3DFMT_V8U8 = 60, D3DFMT_Q8W8V8U8 = 63,
               D3DFMT_V16U16 = 64, D3DFMT_D16_LOCKABLE = 70, D3DFMT_D24S8 = 75, D3DFMT_D16 = 80, D3DFMT_L16 = 81,
               D3DFMT_D32F_LOCKABLE = 82, D3DFMT_Q16W16V16U16 = 110, D3DFMT_R16F, D3DFMT_G16R16F, D3DFMT_A16B16G16R16F,
               D3DFMT_R32F, D3DFMT_G32R32F, D3DFMT_A32B32G32R32F, D3DFMT_A8 = 28 };

struct VideoFormat { DWORD code; BYTE bpp, align, bottom_up, yuv; };
/* bits per pixel, row alignment mask, bottom-up (RGB), YUV */
const VideoFormat video_formats[] = {
    { 118 /* D3DFMT_A1 */, 1, 3, 1, 0 }, { fcc('4','P','x','x'), 4, 3, 1, 0 },
    { 25 /* D3DFMT_A1R5G5B5 */, 16, 3, 1, 0 }, { 26 /* D3DFMT_A4R4G4B4 */, 16, 3, 1, 0 },
    { D3DFMT_R8G8B8, 24, 3, 1, 0 }, { D3DFMT_A8R8G8B8, 32, 3, 1, 0 }, { D3DFMT_X8R8G8B8, 32, 3, 1, 0 },
    { D3DFMT_R5G6B5, 16, 3, 1, 0 }, { D3DFMT_X1R5G5B5, 16, 3, 1, 0 }, { D3DFMT_A8B8G8R8, 32, 3, 1, 0 },
    { D3DFMT_A2B10G10R10, 32, 3, 1, 0 }, { D3DFMT_A2R10G10B10, 32, 3, 1, 0 }, { D3DFMT_P8, 8, 3, 1, 0 },
    { D3DFMT_L8, 8, 3, 0, 0 }, { D3DFMT_D16, 16, 3, 0, 0 }, { D3DFMT_L16, 16, 3, 0, 0 },
    { D3DFMT_A16B16G16R16F, 64, 3, 1, 0 },
    { fcc('A','Y','U','V'), 32, 3, 0, 1 }, { fcc('I','4','2','0'), 12, 0, 0, 1 }, { fcc('I','M','C','1'), 16, 3, 0, 1 },
    { fcc('I','M','C','2'), 12, 0, 0, 1 }, { fcc('I','M','C','3'), 16, 3, 0, 1 }, { fcc('I','M','C','4'), 12, 0, 0, 1 },
    { fcc('I','Y','U','V'), 12, 0, 0, 1 }, { fcc('N','V','1','1'), 12, 0, 0, 1 }, { fcc('N','V','1','2'), 12, 0, 0, 1 },
    { fcc('P','0','1','0'), 24, 0, 0, 1 }, { fcc('U','Y','V','Y'), 16, 0, 0, 1 }, { fcc('Y','U','Y','2'), 16, 0, 0, 1 },
    { fcc('Y','V','1','2'), 12, 0, 0, 1 }, { fcc('Y','V','Y','U'), 16, 0, 0, 1 },
    { fcc('Y','2','1','6'), 32, 0, 0, 1 }, { fcc('v','4','1','0'), 32, 0, 0, 1 }, { fcc('Y','4','1','P'), 12, 0, 0, 1 },
};
const VideoFormat *find_code(DWORD code)
{
    for (const auto &f : video_formats) if (f.code == code) return &f;
    return nullptr;
}
/* DirectShow's RGB subtypes ({e436eb78..7e-524f-11ce-9f53-0020af0ba770} and ARGB/A2) answer like the MF ones */
static constexpr GUID MEDIASUBTYPE_ARGB1555_ = { 0x297c55af, 0xe209, 0x4cb3, { 0xb7, 0x57, 0xc7, 0x6d, 0x6b, 0x9c, 0x88, 0xa8 } };
static constexpr GUID MEDIASUBTYPE_ARGB4444_ = { 0x6e6415e6, 0x5c24, 0x425f, { 0x93, 0xcd, 0x80, 0x10, 0x2b, 0x3d, 0x1c, 0xca } };
static constexpr GUID MEDIASUBTYPE_A2R10G10B10_ = { 0x2f8bb76d, 0xb644, 0x4550, { 0xac, 0xf3, 0xd3, 0x0c, 0xaa, 0x65, 0xd5, 0xc5 } };
static constexpr GUID MEDIASUBTYPE_A2B10G10R10_ = { 0x576f7893, 0xbdf6, 0x48c4, { 0x87, 0x5f, 0xae, 0x7b, 0x81, 0x83, 0x45, 0x67 } };
WINAPI TT_NOSP const VideoFormat *find_format(const GUID &g)
{
    if (!memcmp(&g.d2, MF_BASE_TAIL, 10) && g.d4[7] == 0x71) return find_code(g.d1);
    if (g == MEDIASUBTYPE_ARGB1555_) return find_code(25);
    if (g == MEDIASUBTYPE_ARGB4444_) return find_code(26);
    if (g == MEDIASUBTYPE_A2R10G10B10_) return find_code(D3DFMT_A2R10G10B10);
    if (g == MEDIASUBTYPE_A2B10G10R10_) return find_code(D3DFMT_A2B10G10R10);
    static const BYTE ds_tail[10] = { 0x4f, 0x52, 0xce, 0x11, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b };
    if (!memcmp(&g.d2, ds_tail, 10) && g.d4[6] == 0xa7 && g.d4[7] == 0x70 && g.d1 >= 0xe436eb78 && g.d1 <= 0xe436eb7e) {
        static const DWORD map[] = { 118, fcc('4','P','x','x'), D3DFMT_P8, D3DFMT_R5G6B5, D3DFMT_X1R5G5B5, D3DFMT_R8G8B8, D3DFMT_X8R8G8B8 };
        return find_code(map[g.d1 - 0xe436eb78]);
    }
    return nullptr;
}
GUID mf_subtype(DWORD code)
{
    GUID g;
    g.d1 = code;
    memcpy(&g.d2, MF_BASE_TAIL, 10);
    g.d4[6] = 0x9b; g.d4[7] = 0x71;
    return g;
}
uint64_t stride_for64(const VideoFormat *f, UINT width)
{
    if (f->bpp < 8) return (((uint64_t)width * f->bpp + 7) / 8 + f->align) & ~(uint64_t)f->align;
    if (f->code == fcc('P','0','1','0')) return (uint64_t)width * 2;
    if (f->code == fcc('Y','4','1','P')) return (((uint64_t)width + 7) / 8) * 12;
    return ((uint64_t)width * (f->bpp / 8) + f->align) & ~(uint64_t)f->align;
}
UINT stride_for(const VideoFormat *f, UINT width) { return (UINT)stride_for64(f, width); }
bool planar_420(DWORD code)
{
    return code == fcc('I','M','C','2') || code == fcc('I','M','C','4') || code == fcc('N','V','1','2') || code == fcc('Y','V','1','2') ||
           code == fcc('I','4','2','0') || code == fcc('I','Y','U','V');
}
}   /* namespace */

static WINAPI TT_NOSP HRESULT tt_MFGetStrideForBitmapInfoHeader(DWORD code, DWORD width, LONG *stride)
{
    if (!stride || !tt_mem_writable(stride, sizeof *stride)) return E_POINTER;
    const VideoFormat *f = find_code(code);
    if (!f || !width) {
        LONG z = 0;
        return tt_probe_poke_copy(stride, &z, sizeof z) ? MF_E_INVALIDMEDIATYPE : E_POINTER;
    }
    UINT s = stride_for(f, width);
    LONG val = f->bottom_up ? (LONG)(0u - s) : (LONG)s;
    return tt_probe_poke_copy(stride, &val, sizeof val) ? S_OK : E_POINTER;
}

uint64_t tt_mf_video_stride64(DWORD code, UINT width, bool *yuv)
{
    const VideoFormat *f = find_code(code);
    if (!f) return 0;
    *yuv = f->yuv;
    return stride_for64(f, width);
}

UINT tt_mf_video_stride(DWORD code, UINT width, bool *yuv)
{
    uint64_t s = tt_mf_video_stride64(code, width, yuv);
    return s > 0xFFFFFFFFu ? 0 : (UINT)s;
}

static WINAPI TT_NOSP HRESULT tt_MFCalculateImageSize(const GUID *sub, UINT w, UINT h, UINT *size)
{
    GUID g{};
    if (!sub || !size || !tt_probe_peek_copy(&g, sub, sizeof g) || !tt_mem_writable(size, sizeof *size)) return E_POINTER;
    const VideoFormat *f = find_format(g);
    if (!f || !h) {
        UINT z = 0;
        return tt_probe_poke_copy(size, &z, sizeof z) ? E_INVALIDARG : E_POINTER;
    }
    DWORD c = f->code;
    /* bytes = row * h * num / den, all in 64-bit: apps size buffers from this, it must never wrap */
    uint64_t row, w2 = ((uint64_t)w + 1) & ~1ull, num = 1, den = 1;
    if (planar_420(c)) { row = w2; num = 3; den = 2; }   /* 2x2 chroma blocks */
    else if (c == fcc('P','0','1','0')) { row = w2; num = 3; }
    else if (c == fcc('N','V','1','1')) { row = ((uint64_t)w + 3) & ~3ull; num = 3; den = 2; }
    else if (c == D3DFMT_L8 || c == D3DFMT_L16 || c == D3DFMT_D16) row = (uint64_t)w * (f->bpp / 8);
    else row = stride_for64(f, w);
    uint64_t n = row <= 0xFFFFFFFFu ? row * h : ~0ull;   /* both below 2^32: no wrap */
    if (n <= 0xFFFFFFFFu) n = n * num / den;
    if (n > 0xFFFFFFFFu) {
        UINT z = 0;
        return tt_probe_poke_copy(size, &z, sizeof z) ? (HRESULT)0x80070216 : E_POINTER;   /* INTSAFE_E_ARITHMETIC_OVERFLOW */
    }
    UINT val = (UINT)n;
    return tt_probe_poke_copy(size, &val, sizeof val) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_MFGetPlaneSize(DWORD code, DWORD w, DWORD h, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return E_POINTER;
    const VideoFormat *f = find_code(code);
    uint64_t stride = f ? stride_for64(f, w) : 0;
    uint64_t n = !h ? 0 : (stride > 0xFFFFFFFFull / h ? ~0ull : stride * (uint64_t)h);
    if (n <= 0xFFFFFFFFull && (planar_420(code) || code == fcc('N','V','1','1') || code == fcc('P','0','1','0')))
        n = n * 3ull / 2ull;
    if (n > 0xFFFFFFFFull) { *size = 0; return (HRESULT)0x80070216; }   /* INTSAFE_E_ARITHMETIC_OVERFLOW */
    *size = (DWORD)n;
    return S_OK;
}

static WINAPI BOOL tt_MFIsFormatYUV(DWORD code)
{
    switch (code) {
    case fcc('U','Y','V','Y'): case fcc('Y','U','Y','2'): case fcc('A','Y','U','V'): case fcc('I','M','C','1'):
    case fcc('I','M','C','2'): case fcc('Y','V','1','2'): case fcc('N','V','1','1'): case fcc('N','V','1','2'):
    case fcc('Y','2','1','0'): case fcc('Y','2','1','6'):
        return TRUE;
    }
    return FALSE;
}

static inline __attribute__((always_inline)) void mf_copy_bytes(BYTE *dst, const BYTE *src, size_t n)
{
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(n) :: "memory");
#else
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
#endif
}

static WINAPI TT_NOSP HRESULT tt_MFCopyImage(BYTE *dst, LONG dst_stride, const BYTE *src, LONG src_stride, DWORD width, DWORD lines)
{
    if (!dst || !src) return E_POINTER;
    if (!width || !lines) return S_OK;
    size_t total = 0;
    if (dst_stride > 0 && dst_stride == src_stride && (DWORD)dst_stride == width &&
        tt::checked_mul((size_t)width, (size_t)lines, &total)) {
        mf_copy_bytes(dst, src, total);   /* one block when the rows are packed */
        return S_OK;
    }
    for (; lines; lines--, dst += dst_stride, src += src_stride) mf_copy_bytes(dst, src, width);
    return S_OK;
}

/* ================================================================== frame rates, MFllMulDiv */

namespace {
struct KnownRate { ULONGLONG time; UINT num, den; };
const KnownRate known_rates[] = {
    { 417188, 24000, 1001 }, { 416667, 24, 1 }, { 400000, 25, 1 }, { 333667, 30000, 1001 },
    { 333333, 30, 1 }, { 200000, 50, 1 }, { 166833, 60000, 1001 }, { 166667, 60, 1 },
};
}

static WINAPI TT_NOSP HRESULT tt_MFFrameRateToAverageTimePerFrame(UINT num, UINT den, ULONGLONG *avg)
{
    if (!avg || !tt_mem_writable(avg, sizeof *avg)) return E_POINTER;
    ULONGLONG res = num ? (ULONGLONG)den * 10000000 / num : 0;
    for (const auto &k : known_rates) if (k.num == num && k.den == den) { res = k.time; break; }
    return tt_poke_copy(avg, &res, sizeof res) ? S_OK : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFAverageTimePerFrameToFrameRate(ULONGLONG avg, UINT *num, UINT *den)
{
    if (!num || !den || !tt_mem_writable(num, sizeof *num) || !tt_mem_writable(den, sizeof *den)) return E_POINTER;
    UINT out_n = 0, out_d = 0;
    bool matched = false;
    for (const auto &k : known_rates)
        if (avg + 30 >= k.time && avg <= k.time + 30) { out_n = k.num; out_d = k.den; matched = true; break; }
    if (!matched && avg) {
        if (avg > 100000000) avg = 100000000;
        ULONGLONG a = 10000000, b = avg;
        while (b) { ULONGLONG m = a % b; a = b; b = m; }
        out_n = (UINT)(10000000 / a);
        out_d = (UINT)(avg / a);
    }
    if (!tt_poke_copy(num, &out_n, sizeof out_n) || !tt_poke_copy(den, &out_d, sizeof out_d)) return E_POINTER;
    return S_OK;
}

/* (val * num + factor) / denom with a 128-bit intermediate (sign and magnitude: no __int128 on i386);
 * saturates like Windows on overflow */
namespace {
struct U128 { uint64_t hi, lo; };
U128 mul64(uint64_t a, uint64_t b)
{
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint64_t mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl;
    return { hh + (lh >> 32) + (hl >> 32) + (mid >> 32), (mid << 32) | (uint32_t)ll };
}
bool lt(U128 a, U128 b) { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo); }
U128 sub(U128 a, U128 b) { return { a.hi - b.hi - (a.lo < b.lo), a.lo - b.lo }; }
U128 add(U128 a, U128 b) { uint64_t lo = a.lo + b.lo; return { a.hi + b.hi + (lo < a.lo), lo }; }
}

static WINAPI LONGLONG tt_MFllMulDiv(LONGLONG val, LONGLONG num, LONGLONG denom, LONGLONG factor)
{
    auto mag = [](LONGLONG v) { return v < 0 ? 0 - (uint64_t)v : (uint64_t)v; };
    /* product with its sign, then the factor added as signed magnitudes */
    bool neg = (val < 0) != (num < 0);
    U128 p = mul64(mag(val), mag(num));
    if (!p.hi && !p.lo) neg = false;
    U128 f = { 0, mag(factor) };
    if ((factor < 0) == neg) p = add(p, f);
    else if (lt(p, f)) { p = sub(f, p); neg = !neg; }
    else p = sub(p, f);
    if (denom < 0) neg = !neg;
    uint64_t d = mag(denom);
    if (!d || p.hi >= d) return neg ? INT64_MIN : INT64_MAX;
    /* the quotient fits in 64 bits: long division, one bit at a time */
    uint64_t q = 0, rem = p.hi;
    for (int i = 63; i >= 0; i--) {
        bool top = rem >> 63;
        rem = rem << 1 | (p.lo >> i & 1);
        q <<= 1;
        if (top || rem >= d) { rem -= d; q |= 1; }
    }
    if (q >= (uint64_t)INT64_MAX) return neg ? INT64_MIN : INT64_MAX;
    return neg ? -(LONGLONG)q : (LONGLONG)q;
}

/* ================================================================== DXGI and Direct3D 9 formats */

namespace {
enum : DWORD { DXGI_R32G32B32A32_FLOAT = 2, DXGI_R16G16B16A16_FLOAT = 10, DXGI_R16G16B16A16_UNORM = 11,
               DXGI_R16G16B16A16_SNORM = 13, DXGI_R32G32_FLOAT = 16, DXGI_R10G10B10A2_UNORM = 24,
               DXGI_R8G8B8A8_UNORM = 28, DXGI_R8G8B8A8_UNORM_SRGB = 29, DXGI_R8G8B8A8_SNORM = 31,
               DXGI_R16G16_FLOAT = 34, DXGI_R16G16_UNORM = 35, DXGI_R16G16_SNORM = 37, DXGI_D32_FLOAT = 40,
               DXGI_R32_FLOAT = 41, DXGI_D24_UNORM_S8_UINT = 45, DXGI_R8G8_SNORM = 51, DXGI_R16_FLOAT = 54,
               DXGI_D16_UNORM = 55, DXGI_R16_UNORM = 56, DXGI_R8_UNORM = 61, DXGI_A8_UNORM = 65,
               DXGI_BC1_UNORM = 71, DXGI_BC1_UNORM_SRGB, DXGI_BC2_UNORM = 74, DXGI_BC2_UNORM_SRGB,
               DXGI_BC3_UNORM = 77, DXGI_BC3_UNORM_SRGB, DXGI_B8G8R8A8_UNORM = 87, DXGI_B8G8R8X8_UNORM,
               DXGI_B8G8R8A8_UNORM_SRGB = 91, DXGI_B8G8R8X8_UNORM_SRGB = 93, DXGI_AYUV = 100, DXGI_Y410, DXGI_Y416,
               DXGI_NV12, DXGI_P010, DXGI_P016, DXGI_420_OPAQUE, DXGI_YUY2, DXGI_Y210, DXGI_Y216, DXGI_NV11,
               DXGI_AI44, DXGI_IA44, DXGI_P8, DXGI_A8P8 };
const DWORD D3DFMT_DXT1 = fcc('D','X','T','1'), D3DFMT_DXT2 = fcc('D','X','T','2'), D3DFMT_DXT4 = fcc('D','X','T','4');
/* one D3D9 format per DXGI format; the first row of a DXGI format is what the reverse map gives */
const struct { DWORD dxgi, d3d; } dxgi_map[] = {
    { DXGI_R32G32B32A32_FLOAT, D3DFMT_A32B32G32R32F }, { DXGI_R16G16B16A16_FLOAT, D3DFMT_A16B16G16R16F },
    { DXGI_R16G16B16A16_UNORM, D3DFMT_A16B16G16R16 }, { DXGI_R16G16B16A16_SNORM, D3DFMT_Q16W16V16U16 },
    { DXGI_R32G32_FLOAT, D3DFMT_G32R32F }, { DXGI_R10G10B10A2_UNORM, D3DFMT_A2B10G10R10 },
    { DXGI_R8G8B8A8_SNORM, D3DFMT_Q8W8V8U8 }, { DXGI_R16G16_FLOAT, D3DFMT_G16R16F }, { DXGI_R16G16_UNORM, D3DFMT_G16R16 },
    { DXGI_R16G16_SNORM, D3DFMT_V16U16 }, { DXGI_D32_FLOAT, D3DFMT_D32F_LOCKABLE }, { DXGI_R32_FLOAT, D3DFMT_R32F },
    { DXGI_D24_UNORM_S8_UINT, D3DFMT_D24S8 }, { DXGI_R8G8_SNORM, D3DFMT_V8U8 }, { DXGI_R16_FLOAT, D3DFMT_R16F },
    { DXGI_D16_UNORM, D3DFMT_D16_LOCKABLE }, { DXGI_R16_UNORM, D3DFMT_L16 }, { DXGI_R8_UNORM, D3DFMT_L8 },
    { DXGI_A8_UNORM, D3DFMT_A8 }, { DXGI_BC1_UNORM, D3DFMT_DXT1 }, { DXGI_BC1_UNORM_SRGB, D3DFMT_DXT1 },
    { DXGI_BC2_UNORM, D3DFMT_DXT2 }, { DXGI_BC2_UNORM_SRGB, D3DFMT_DXT2 }, { DXGI_BC3_UNORM, D3DFMT_DXT4 },
    { DXGI_BC3_UNORM_SRGB, D3DFMT_DXT4 }, { DXGI_R8G8B8A8_UNORM, D3DFMT_A8B8G8R8 },
    { DXGI_B8G8R8A8_UNORM, D3DFMT_A8R8G8B8 }, { DXGI_B8G8R8A8_UNORM_SRGB, D3DFMT_A8R8G8B8 },
    { DXGI_R8G8B8A8_UNORM_SRGB, D3DFMT_A8R8G8B8 }, { DXGI_B8G8R8X8_UNORM, D3DFMT_X8R8G8B8 },
    { DXGI_B8G8R8X8_UNORM_SRGB, D3DFMT_X8R8G8B8 },
    { DXGI_AYUV, fcc('A','Y','U','V') }, { DXGI_Y410, fcc('Y','4','1','0') }, { DXGI_Y416, fcc('Y','4','1','6') },
    { DXGI_NV12, fcc('N','V','1','2') }, { DXGI_P010, fcc('P','0','1','0') }, { DXGI_P016, fcc('P','0','1','6') },
    { DXGI_420_OPAQUE, fcc('4','2','0','O') }, { DXGI_YUY2, fcc('Y','U','Y','2') }, { DXGI_Y210, fcc('Y','2','1','0') },
    { DXGI_Y216, fcc('Y','2','1','6') }, { DXGI_NV11, fcc('N','V','1','1') }, { DXGI_AI44, fcc('A','I','4','4') },
    { DXGI_IA44, fcc('I','A','4','4') }, { DXGI_P8, D3DFMT_P8 }, { DXGI_A8P8, D3DFMT_A8P8 },
};
}

static WINAPI DWORD tt_MFMapDXGIFormatToDX9Format(DWORD dxgi)
{
    for (const auto &m : dxgi_map) if (m.dxgi == dxgi) return m.d3d;
    return 0;
}
static WINAPI DWORD tt_MFMapDX9FormatToDXGIFormat(DWORD d3d)
{
    for (const auto &m : dxgi_map) if (m.d3d == d3d) return m.dxgi;
    return 0;   /* DXGI_FORMAT_UNKNOWN */
}

/* ================================================================== MFVIDEOFORMAT */

namespace {
struct MFRatio_ { DWORD num, den; };
struct MFVideoArea_ { WORD fx; SHORT x; WORD fy; SHORT y; LONG cx, cy; };
struct MFVideoInfo_ {
    DWORD width, height;
    MFRatio_ par;
    DWORD chroma, interlace, transfer, primaries, matrix, lighting;
    MFRatio_ fps;
    DWORD range;
    MFVideoArea_ geometric, minimum, panscan;
    ULONGLONG flags;
};
struct MFVIDEOFORMAT_ {
    DWORD size;
    MFVideoInfo_ info;
    GUID format;
    struct { LONGLONG bitrate, error_rate; DWORD max_keyframe_spacing; } compressed;
    struct { DWORD format, palette_entries; DWORD palette[1]; } surface;
};
static_assert(sizeof(MFVIDEOFORMAT_) == 176, "MFVIDEOFORMAT layout");
constexpr size_t PALETTE_OFFSET = offsetof(MFVIDEOFORMAT_, surface.palette);
enum : ULONGLONG { PAD_TO_MASK = 3, CONTENT_HINT_MASK = 0x1c, ANALOG_PROTECTED = 0x20, DIGITALLY_PROTECTED = 0x40,
                   PAN_SCAN_ENABLED = 0x20000, BOTTOM_UP = 0x80000 };
enum : DWORD { INTERLACE_PROGRESSIVE = 2, INTERLACE_MIXED = 7, TRANSFUNC_10 = 1, TRANSFUNC_SRGB = 7, PRIMARIES_BT709 = 2,
               LIGHTING_OFFICE = 2, RANGE_NORMAL = 1 };

UINT get_u32(IMFMediaType_ *t, const GUID &k) { UINT v = 0; return mf_get_u32(t, k, &v) >= 0 ? v : 0; }
void get_ratio(IMFMediaType_ *t, const GUID &k, MFRatio_ *r) { ULONGLONG v = 0; if (mf_get_u64(t, k, &v) >= 0) { r->num = (DWORD)(v >> 32); r->den = (DWORD)v; } }
HRESULT set_blob_guest(IMFMediaType_ *t, const GUID &k, const void *p, UINT n)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    BYTE *gbuf = (BYTE *)tt_heap_alloc(n ? n : 1, false);
    if (!gbuf) return E_OUTOFMEMORY;
    if (n) memcpy(gbuf, p, n);
    tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free, false);
    HRESULT hr;
    { tt::AppCall app; hr = t->SetBlob(sg, gbuf, n); }
    gbuf_undo.end();
    tt_heap_free(gbuf);
    return hr;
}
/* sets items until the first failure, then keeps that HRESULT */
struct Setter {
    IMFMediaType_ *t; HRESULT hr = S_OK;
    void u32(const GUID &k, UINT v)
    {
        if (hr < 0) return;
        tt::StackGuid sg(k);
        if (!sg) { hr = E_OUTOFMEMORY; return; }
        tt::AppCall app;
        hr = t->SetUINT32(sg, v);
    }
    void u64(const GUID &k, DWORD hi, DWORD lo)
    {
        if (hr < 0) return;
        hr = mf_set_u64(t, k, (ULONGLONG)hi << 32 | lo);
    }
    void guid(const GUID &k, const GUID &v)
    {
        if (hr < 0) return;
        tt::StackGuid sg_k(k);
        tt::StackGuid sg_v(v);
        if (!sg_k || !sg_v) { hr = E_OUTOFMEMORY; return; }
        tt::AppCall app;
        hr = t->SetGUID(sg_k, sg_v);
    }
    void blob(const GUID &k, const void *p, UINT n) { if (hr >= 0) hr = set_blob_guest(t, k, p, n); }
};
}   /* namespace */

HRESULT tt_mf_video_format(IMFMediaType_ *t, void **out, UINT *out_size)
{
    if (!t || !out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (out_size && !tt_mem_writable(out_size, sizeof(*out_size))) return E_POINTER;
    if (!tt_probe_com_iface(t, 33, true)) return E_INVALIDARG;
    UINT palette = 0, user = 0;
    uint64_t size = sizeof(MFVIDEOFORMAT_);   /* 64-bit: no wrap on i386 */
    HRESULT phr = mf_get_blob_size(t, MF_MT_PALETTE, &palette);
    if (phr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (phr >= 0 && PALETTE_OFFSET + ((uint64_t)palette / 4 + 1) * 4 > size)
        size = PALETTE_OFFSET + ((uint64_t)palette / 4 + 1) * 4;
    else if (phr < 0) palette = 0;
    HRESULT uhr = mf_get_blob_size(t, MF_MT_USER_DATA, &user);
    if (uhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (uhr >= 0) size += user;
    else user = 0;
    if (size > 0xFFFFFFFFu || size > SIZE_MAX) return E_OUTOFMEMORY;
    MFVIDEOFORMAT_ *f = (MFVIDEOFORMAT_ *)tt_CoTaskMemAlloc((size_t)size);
    if (!f) return E_OUTOFMEMORY;
    tt::UnwindUndo f_undo(f, [](void *p) { if (p && !tt_unwind_ending) tt_CoTaskMemFree(p); });
    memset(f, 0, (size_t)size);
    f->size = (DWORD)size;
    GUID sub = {};
    HRESULT ghr = mf_get_guid(t, MF_MT_SUBTYPE, &sub);
    if (ghr >= 0) { f->format = sub; f->surface.format = sub.d1; }
    MFRatio_ fs = {};
    get_ratio(t, MF_MT_FRAME_SIZE, &fs);
    f->info.width = fs.num; f->info.height = fs.den;
    get_ratio(t, MF_MT_PIXEL_ASPECT_RATIO, &f->info.par);
    get_ratio(t, MF_MT_FRAME_RATE, &f->info.fps);
    f->info.chroma = get_u32(t, MF_MT_VIDEO_CHROMA_SITING);
    f->info.interlace = get_u32(t, MF_MT_INTERLACE_MODE);
    f->info.transfer = get_u32(t, MF_MT_TRANSFER_FUNCTION);
    f->info.primaries = get_u32(t, MF_MT_VIDEO_PRIMARIES);
    f->info.matrix = get_u32(t, MF_MT_YUV_MATRIX);
    f->info.lighting = get_u32(t, MF_MT_VIDEO_LIGHTING);
    f->info.range = get_u32(t, MF_MT_VIDEO_NOMINAL_RANGE);
    mf_get_blob(t, MF_MT_GEOMETRIC_APERTURE, (BYTE *)&f->info.geometric, sizeof f->info.geometric);
    mf_get_blob(t, MF_MT_MINIMUM_DISPLAY_APERTURE, (BYTE *)&f->info.minimum, sizeof f->info.minimum);
    ULONGLONG flags = get_u32(t, MF_MT_PAD_CONTROL_FLAGS) & PAD_TO_MASK;
    flags |= ((ULONGLONG)get_u32(t, MF_MT_SOURCE_CONTENT_HINT) << 2) & CONTENT_HINT_MASK;
    flags |= ((ULONGLONG)get_u32(t, MF_MT_DRM_FLAGS) << 5) & (ANALOG_PROTECTED | DIGITALLY_PROTECTED);
    if (get_u32(t, MF_MT_PAN_SCAN_ENABLED)) {
        flags |= PAN_SCAN_ENABLED;
        mf_get_blob(t, MF_MT_PAN_SCAN_APERTURE, (BYTE *)&f->info.panscan, sizeof f->info.panscan);
    }
    if ((int)get_u32(t, MF_MT_DEFAULT_STRIDE) < 0) flags |= BOTTOM_UP;
    f->info.flags = flags;
    f->compressed.bitrate = get_u32(t, MF_MT_AVG_BITRATE);
    f->compressed.error_rate = get_u32(t, MF_MT_AVG_BIT_ERROR_RATE);
    f->compressed.max_keyframe_spacing = get_u32(t, MF_MT_MAX_KEYFRAME_SPACING);
    if (palette) {
        f->surface.palette_entries = palette / 4;
        mf_get_blob(t, MF_MT_PALETTE, (BYTE *)f->surface.palette, palette);
    }
    if (user) mf_get_blob(t, MF_MT_USER_DATA, (BYTE *)f + size - user, user);
    UINT sz = (UINT)size;
    if (out_size && !tt_probe_poke_copy(out_size, &sz, sizeof(sz))) {
        f_undo.end();
        tt_CoTaskMemFree(f);
        return E_POINTER;
    }
    void *fp = f;
    if (!tt_probe_poke_copy(out, &fp, sizeof(fp))) {
        UINT z = 0;
        if (out_size) (void)tt_probe_poke_copy(out_size, &z, sizeof(z));
        f_undo.end();
        tt_CoTaskMemFree(f);
        return E_POINTER;
    }
    f_undo.end();
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateMFVideoFormatFromMFMediaType(IMFMediaType_ *t, MFVIDEOFORMAT_ **out, UINT *size)
{
    if (!t || !out || !size) return E_POINTER;
    return tt_mf_video_format(t, (void **)out, size);
}

static void delete_trybuf(void *p) { delete static_cast<tt::TryBuf *>(p); }

static WINAPI HRESULT tt_MFInitMediaTypeFromMFVideoFormat(IMFMediaType_ *t, const MFVIDEOFORMAT_ *f, UINT size)
{
    if (!t || !f || size < sizeof *f) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 33, true) || !tt_mem_readable(f, size)) return E_INVALIDARG;
    MFVIDEOFORMAT_ hdr{};
    if (!tt_peek_copy(&hdr, f, sizeof(hdr))) return E_INVALIDARG;
    if (hdr.size != size) return E_INVALIDARG;
    /* the palette is counted past the one entry the struct has, as Windows does; 64-bit, no wrap on i386 */
    const uint32_t pal_entries = hdr.surface.palette_entries;
    const uint64_t pal_end = PALETTE_OFFSET + ((uint64_t)pal_entries + 1) * 4;
    if (size < pal_end) return E_INVALIDARG;
    std::unique_ptr<tt::TryBuf> pal_buf, user_buf;
    size_t user_off = sizeof hdr;
    if (pal_entries) {
        const size_t pal_bytes = (size_t)((uint64_t)pal_entries * 4);
        pal_buf.reset(new (std::nothrow) tt::TryBuf());
        if (!pal_buf || !pal_buf->append((const BYTE *)f + PALETTE_OFFSET, pal_bytes)) return E_OUTOFMEMORY;
        user_off = (size_t)pal_end;
    }
    if (size > user_off) {
        user_buf.reset(new (std::nothrow) tt::TryBuf());
        if (!user_buf || !user_buf->append((const BYTE *)f + user_off, size - user_off)) return E_OUTOFMEMORY;
    }
    tt::UnwindUndo pal_u(pal_buf.get(), delete_trybuf);
    tt::UnwindUndo user_u(user_buf.get(), delete_trybuf);
    Setter s{ t };
    const MFVideoInfo_ &i = hdr.info;
    s.guid(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    static const GUID null = {};
    if (memcmp(&hdr.format, &null, sizeof null)) s.guid(MF_MT_SUBTYPE, hdr.format);
    const VideoFormat *vf = find_format(hdr.format);
    if (vf) { s.u32(MF_MT_FIXED_SIZE_SAMPLES, 1); s.u32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1); }
    if (i.width && i.height) {
        s.u64(MF_MT_FRAME_SIZE, i.width, i.height);
        UINT stride = vf ? stride_for(vf, i.width) : 0;
        if (stride) {
            if (!vf->yuv && (i.flags & BOTTOM_UP)) stride = (UINT)-(int)stride;
            s.u32(MF_MT_DEFAULT_STRIDE, stride);
        }
        UINT sample = 0;
        if (tt_MFCalculateImageSize(&hdr.format, i.width, i.height, &sample) >= 0) s.u32(MF_MT_SAMPLE_SIZE, sample);
    }
    if (i.par.den) s.u64(MF_MT_PIXEL_ASPECT_RATIO, i.par.num, i.par.den);
    if (i.chroma) s.u32(MF_MT_VIDEO_CHROMA_SITING, i.chroma);
    if (i.interlace) s.u32(MF_MT_INTERLACE_MODE, i.interlace);
    if (i.transfer) s.u32(MF_MT_TRANSFER_FUNCTION, i.transfer);
    if (i.primaries) s.u32(MF_MT_VIDEO_PRIMARIES, i.primaries);
    if (i.matrix) s.u32(MF_MT_YUV_MATRIX, i.matrix);
    if (i.lighting) s.u32(MF_MT_VIDEO_LIGHTING, i.lighting);
    if (i.fps.den) s.u64(MF_MT_FRAME_RATE, i.fps.num, i.fps.den);
    if (i.range) s.u32(MF_MT_VIDEO_NOMINAL_RANGE, i.range);
    if (i.geometric.cx && i.geometric.cy) s.blob(MF_MT_GEOMETRIC_APERTURE, &i.geometric, sizeof i.geometric);
    if (i.minimum.cx && i.minimum.cy) s.blob(MF_MT_MINIMUM_DISPLAY_APERTURE, &i.minimum, sizeof i.minimum);
    if (i.panscan.cx && i.panscan.cy) s.blob(MF_MT_PAN_SCAN_APERTURE, &i.panscan, sizeof i.panscan);
    if (i.flags & PAN_SCAN_ENABLED) s.u32(MF_MT_PAN_SCAN_ENABLED, 1);
    if (i.flags & PAD_TO_MASK) s.u32(MF_MT_PAD_CONTROL_FLAGS, (UINT)(i.flags & PAD_TO_MASK));
    if (i.flags & CONTENT_HINT_MASK) s.u32(MF_MT_SOURCE_CONTENT_HINT, (UINT)((i.flags & CONTENT_HINT_MASK) >> 2));
    if (i.flags & (ANALOG_PROTECTED | DIGITALLY_PROTECTED)) s.u32(MF_MT_DRM_FLAGS, (UINT)((i.flags & (ANALOG_PROTECTED | DIGITALLY_PROTECTED)) >> 5));
    if (hdr.compressed.bitrate) s.u32(MF_MT_AVG_BITRATE, (UINT)hdr.compressed.bitrate);
    if (hdr.compressed.error_rate) s.u32(MF_MT_AVG_BIT_ERROR_RATE, (UINT)hdr.compressed.error_rate);
    if (hdr.compressed.max_keyframe_spacing) s.u32(MF_MT_MAX_KEYFRAME_SPACING, hdr.compressed.max_keyframe_spacing);
    if (pal_buf && pal_buf->size()) s.blob(MF_MT_PALETTE, pal_buf->data(), (UINT)pal_buf->size());
    if (user_buf && user_buf->size()) s.blob(MF_MT_USER_DATA, user_buf->data(), (UINT)user_buf->size());
    return s.hr;
}

static WINAPI TT_NOSP HRESULT tt_MFInitVideoFormat_RGB(MFVIDEOFORMAT_ *f, DWORD w, DWORD h, DWORD d3dfmt)
{
    if (!f) return E_INVALIDARG;
    if (!d3dfmt) d3dfmt = D3DFMT_X8R8G8B8;
    DWORD transfer = TRANSFUNC_10;
    switch (d3dfmt) {
    case D3DFMT_X8R8G8B8: case D3DFMT_R8G8B8: case D3DFMT_A8R8G8B8: case D3DFMT_R5G6B5: case D3DFMT_X1R5G5B5:
    case D3DFMT_A2B10G10R10: case D3DFMT_A2R10G10B10: case D3DFMT_P8:
        transfer = TRANSFUNC_SRGB;
    }
    MFVIDEOFORMAT_ local = {};
    local.size = sizeof local;
    local.info.width = w; local.info.height = h;
    local.info.par = { 1, 1 };
    local.info.interlace = INTERLACE_PROGRESSIVE;
    local.info.transfer = transfer;
    local.info.primaries = PRIMARIES_BT709;
    local.info.lighting = LIGHTING_OFFICE;
    local.info.fps = { 60, 1 };
    local.info.range = RANGE_NORMAL;
    local.info.geometric.cx = (LONG)w; local.info.geometric.cy = (LONG)h;
    local.info.minimum = local.info.geometric;
    local.format = mf_subtype(d3dfmt);
    local.surface.format = d3dfmt;
    return tt_probe_poke_copy(f, &local, sizeof local) ? S_OK : E_POINTER;
}

/* DXVA2_ExtendedFormat bit fields */
static WINAPI TT_NOSP HRESULT tt_MFConvertColorInfoToDXVA(DWORD *dxva, const MFVIDEOFORMAT_ *f)
{
    MFVideoInfo_ i{};
    if (!dxva || !f || !tt_probe_peek_copy(&i, &f->info, sizeof i)) return E_POINTER;
    DWORD sample = i.interlace == INTERLACE_MIXED ? 3 /* DXVA2_SampleFieldInterleavedEvenFirst */ : i.interlace;
    DWORD val = (sample & 0xff) | (i.chroma & 0xf) << 8 | (i.range & 7) << 12 | (i.matrix & 7) << 15 | (i.lighting & 0xf) << 18 |
                (i.primaries & 0x1f) << 22 | (i.transfer & 0x1f) << 27;
    return tt_probe_poke_copy(dxva, &val, sizeof val) ? S_OK : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFConvertColorInfoFromDXVA(MFVIDEOFORMAT_ *f, DWORD dxva)
{
    MFVideoInfo_ i{};
    if (!f || !tt_probe_peek_copy(&i, &f->info, sizeof i)) return E_POINTER;
    i.chroma = (dxva >> 8) & 0xf;
    i.range = (dxva >> 12) & 0x7;
    i.matrix = (dxva >> 15) & 0x7;
    i.lighting = (dxva >> 18) & 0xf;
    i.primaries = (dxva >> 22) & 0x1f;
    i.transfer = (dxva >> 27) & 0x1f;
    return tt_probe_poke_copy(&f->info, &i, sizeof i) ? S_OK : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFInitVideoFormat(MFVIDEOFORMAT_ *f, DWORD std_type)
{
    if (!f) return E_INVALIDARG;
    struct StdSpec {
        DWORD w, h, par_n, par_d, fps_n, fps_d;
        DWORD interlace, chroma, primaries, matrix;
    };
    /* MFStandardVideoFormat values 1..9 (mfobjects.h); Windows 11: PAL has the EBU 3213 primaries (recorded for 2 only) */
    static const StdSpec specs[] = {
        /* 1: NTSC */         {  720,  480, 10, 11, 30000, 1001, 4 /* LowerFirst */, 5 /* MPEG2 */,   5 /* SMPTE170M */,     2 /* BT601 */ },
        /* 2: PAL */          {  720,  576, 12, 11,    25,    1, 3 /* UpperFirst */, 5 /* MPEG2 */,   7 /* EBU3213 */,       2 /* BT601 */ },
        /* 3: DVD_NTSC */     {  720,  480, 10, 11, 30000, 1001, 7 /* Mixed */,      5 /* MPEG2 */,   5 /* SMPTE170M */,     2 /* BT601 */ },
        /* 4: DVD_PAL */      {  720,  576, 12, 11,    25,    1, 7 /* Mixed */,      5 /* MPEG2 */,   7 /* EBU3213 */,       2 /* BT601 */ },
        /* 5: DV_PAL */       {  720,  576, 12, 11,    25,    1, 4 /* LowerFirst */, 6 /* DV_PAL */,  7 /* EBU3213 */,       2 /* BT601 */ },
        /* 6: DV_NTSC */      {  720,  480, 10, 11, 30000, 1001, 4 /* LowerFirst */, 7 /* Cosited */, 5 /* SMPTE170M */,     2 /* BT601 */ },
        /* 7: ATSC_SD480i */  {  704,  480, 10, 11, 30000, 1001, 7 /* Mixed */,      5 /* MPEG2 */,   5 /* SMPTE170M */,     2 /* BT601 */ },
        /* 8: ATSC_HD1080i */ { 1920, 1080,  1,  1, 30000, 1001, 7 /* Mixed */,      5 /* MPEG2 */,   2 /* BT709 */,         1 /* BT709 */ },
        /* 9: ATSC_HD720p */  { 1280,  720,  1,  1, 60000, 1001, 2 /* Progressive */,5 /* MPEG2 */,   2 /* BT709 */,         1 /* BT709 */ },
    };
    if (std_type < 1 || std_type > 9) return E_INVALIDARG;
    const StdSpec &s = specs[std_type - 1];
    MFVIDEOFORMAT_ local = {};
    local.size = sizeof local;
    local.info.width = s.w;
    local.info.height = s.h;
    local.info.par = { s.par_n, s.par_d };
    local.info.chroma = s.chroma;
    local.info.interlace = s.interlace;
    local.info.transfer = 5 /* MFVideoTransFunc_709 */;
    local.info.primaries = s.primaries;
    local.info.matrix = s.matrix;
    local.info.lighting = 3 /* MFVideoLighting_dim */;
    local.info.fps = { s.fps_n, s.fps_d };
    local.info.range = 2 /* MFNominalRange_16_235 */;
    local.info.geometric.cx = (LONG)s.w;
    local.info.geometric.cy = (LONG)s.h;
    local.info.minimum = local.info.geometric;
    local.info.panscan = local.info.geometric;
    return tt_probe_poke_copy(f, &local, sizeof local) ? S_OK : E_POINTER;
}

/* ================================================================== media types from formats */

static WINAPI HRESULT tt_MFCreateVideoMediaTypeFromSubtype(const GUID *sub, IMFMediaType_ **out)
{
    if (!out) return E_INVALIDARG;
    IMFMediaType_ *null_p = nullptr;
    if (!tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_POINTER;
    GUID g{};
    if (!sub || !tt_probe_peek_copy(&g, sub, sizeof g)) return E_POINTER;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    t->SetGUID(MF_MT_SUBTYPE, g);
    if (!tt_probe_poke_copy(out, &t, sizeof t)) {   /* the media type object answers IMFVideoMediaType once the major type is video */
        t->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateVideoMediaType(const MFVIDEOFORMAT_ *f, IMFMediaType_ **out)
{
    if (!out || !tt_poke(out, (IMFMediaType_ *)nullptr)) return E_INVALIDARG;
    if (!f) {
        IMFMediaType_ *t = nullptr;
        HRESULT hr = tt_mf_create_media_type(&t);
        if (hr < 0) return hr;
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (!tt_poke(out, t)) { t->Release(); return E_POINTER; }
        return S_OK;
    }
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, f, sizeof(sz))) return E_INVALIDARG;
    if (sz < sizeof(DWORD) || !tt_mem_readable(f, sz)) return E_INVALIDARG;
    if (!tt::can_alloc_hw(sz)) return E_OUTOFMEMORY;
    tt::TryBuf snap;
    if (!snap.resize(sz)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap.data(), f, sz)) return E_INVALIDARG;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    if ((hr = tt_MFInitMediaTypeFromMFVideoFormat(t, (const MFVIDEOFORMAT_ *)snap.data(), sz)) < 0) { t->Release(); return hr; }
    if (!tt_poke(out, t)) { t->Release(); return E_POINTER; }
    return S_OK;
}

struct __attribute__((packed)) WAVEFORMATEX_hdr { WORD tag, channels; DWORD rate, bytes; WORD align, bits, extra; };
static_assert(sizeof(WAVEFORMATEX_hdr) == 18, "WAVEFORMATEX_hdr size");
/* MFInitMediaTypeFromWaveFormatEx for a format of n bytes: the export wants a whole WAVEFORMATEX whose cbSize
 * fits (Win11 26100), so a 16-byte PCMWAVEFORMAT or a cbSize past the block goes in with cbSize 0 */
static HRESULT init_from_wfx(IMFMediaType_ *t, const void *f, UINT n)
{
    typedef HRESULT (WINAPI *init_t)(IMFMediaType_ *, const void *, UINT);
    static void *init_s;
    const init_t init = (init_t)tt_cached_builtin(&init_s, "mfplat", "MFInitMediaTypeFromWaveFormatEx");
    if (!init) return E_FAIL;
    WAVEFORMATEX_hdr h = {};
    if (n >= sizeof h) {
        if (!tt_peek_copy(&h, f, sizeof h)) return E_INVALIDARG;
        if (sizeof h + h.extra <= n) return init(t, f, n);
        h.extra = 0;
        return init(t, &h, sizeof h);
    }
    if (!tt_peek_copy(&h, f, n < 16 ? n : 16)) return E_INVALIDARG;
    return init(t, &h, sizeof h);
}
static WINAPI HRESULT tt_MFCreateAudioMediaType(const WAVEFORMATEX_hdr *wfx, IMFMediaType_ **out)
{
    if (!out || !wfx || !tt_poke(out, (IMFMediaType_ *)nullptr)) return E_INVALIDARG;
    WORD tag = 0;
    if (!tt_mem_readable(wfx, 16) || !tt_peek_copy(&tag, &wfx->tag, sizeof tag)) return E_INVALIDARG;
    UINT total = 16;
    if (tag != 1 /* WAVE_FORMAT_PCM */) {
        WORD extra = 0;
        if (!tt_peek_copy(&extra, &wfx->extra, sizeof extra)) return E_INVALIDARG;
        total = 18u + extra;
        if (!tt_mem_readable(wfx, total)) return E_INVALIDARG;
    }
    tt::TryBuf snap;
    if (!snap.resize(total)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap.data(), wfx, total)) return E_INVALIDARG;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    /* PCM callers often leave cbSize as garbage or pass a 16-byte PCMWAVEFORMAT: it has no extra bytes */
    if ((hr = init_from_wfx(t, snap.data(), total)) < 0) { t->Release(); return hr; }
    if (!tt_poke(out, t)) { t->Release(); return E_POINTER; }   /* answers IMFAudioMediaType */
    return S_OK;
}

namespace {
struct RECT_ { LONG left, top, right, bottom; };
struct VIDEOINFOHEADER_ { RECT_ src, dst; DWORD bitrate, error_rate; alignas(8) LONGLONG avg_time; BITMAPINFOHEADER_ bmi; };
struct VIDEOINFOHEADER2_ {
    RECT_ src, dst; DWORD bitrate, error_rate; alignas(8) LONGLONG avg_time;
    DWORD interlace_flags, copy_protect_flags, aspect_x, aspect_y, control_flags, reserved2;
    BITMAPINFOHEADER_ bmi;
};
static_assert(sizeof(VIDEOINFOHEADER_) == 88 && sizeof(VIDEOINFOHEADER2_) == 112, "VIDEOINFOHEADER layouts");
enum : DWORD { AMINTERLACE_IsInterlaced = 1, AMINTERLACE_DisplayModeBobOrWeave = 0x80, AMCONTROL_COLORINFO_PRESENT = 0x80 };
}

static void par_of(DWORD ax, DWORD ay, DWORD w, DWORD h, DWORD *px, DWORD *py);

static HRESULT init_from_vih2(IMFMediaType_ *t, const VIDEOINFOHEADER2_ *v, const GUID *sub, DWORD par_x, DWORD par_y)
{
    { tt::AppCall app; t->DeleteAllItems(); }
    Setter s{ t };
    s.guid(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    GUID g;
    if (!sub) {
        DWORD code;
        switch (v->bmi.biBitCount) {
        case 1: code = 118 /* D3DFMT_A1 */; break;
        case 4: code = fcc('4','P','x','x'); break;
        case 8: code = D3DFMT_P8; break;
        case 16: code = D3DFMT_X1R5G5B5; break;
        case 24: code = D3DFMT_R8G8B8; break;
        case 32: code = D3DFMT_X8R8G8B8; break;
        default: return E_INVALIDARG;
        }
        g = mf_subtype(code);
        sub = &g;
    }
    s.guid(MF_MT_SUBTYPE, *sub);
    const VideoFormat *fmt = find_format(*sub);
    if (fmt) {
        s.u32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        s.u32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    }
    DWORD height = v->bmi.biHeight < 0 ? 0u - (DWORD)v->bmi.biHeight : (DWORD)v->bmi.biHeight;   /* INT_MIN safe */
    if (v->bmi.biWidth && height) {
        s.u64(MF_MT_FRAME_SIZE, (DWORD)v->bmi.biWidth, height);
        if (fmt) {
            LONG stride = 0;
            if (tt_MFGetStrideForBitmapInfoHeader(fmt->code, (DWORD)v->bmi.biWidth, &stride) >= 0) {
                if (fmt->bottom_up && v->bmi.biHeight < 0) stride = (LONG)(0u - (DWORD)stride);   /* top-down RGB DIB */
                if (stride) s.u32(MF_MT_DEFAULT_STRIDE, (UINT)stride);
            }
            UINT sample = 0;
            HRESULT ihr = tt_MFCalculateImageSize(sub, (UINT)v->bmi.biWidth, height, &sample);
            if (ihr < 0) return ihr;
            s.u32(MF_MT_SAMPLE_SIZE, sample);
        }
        if (par_x && par_y) s.u64(MF_MT_PIXEL_ASPECT_RATIO, par_x, par_y);
        if (!(v->interlace_flags & AMINTERLACE_IsInterlaced)) s.u32(MF_MT_INTERLACE_MODE, INTERLACE_PROGRESSIVE);
        else if (v->interlace_flags & AMINTERLACE_DisplayModeBobOrWeave) s.u32(MF_MT_INTERLACE_MODE, INTERLACE_MIXED);
    }
    if (v->bmi.biSizeImage) s.u32(MF_MT_SAMPLE_SIZE, v->bmi.biSizeImage);
    if (v->src.left || v->src.top || v->src.right || v->src.bottom) {
        MFVideoArea_ a = {};
        a.x = (SHORT)v->src.left; a.y = (SHORT)v->src.top;
        a.cx = (LONG)((DWORD)v->src.right - (DWORD)v->src.left);
        a.cy = (LONG)((DWORD)v->src.bottom - (DWORD)v->src.top);
        s.u32(MF_MT_PAN_SCAN_ENABLED, 1);
        s.blob(MF_MT_PAN_SCAN_APERTURE, &a, sizeof a);
        s.blob(MF_MT_MINIMUM_DISPLAY_APERTURE, &a, sizeof a);
    }
    if (s.hr >= 0 && v->avg_time > 0) {
        UINT num, den;
        tt_MFAverageTimePerFrameToFrameRate((ULONGLONG)v->avg_time, &num, &den);
        s.u64(MF_MT_FRAME_RATE, num, den);
    }
    if (v->bitrate) s.u32(MF_MT_AVG_BITRATE, v->bitrate);
    if (v->control_flags & AMCONTROL_COLORINFO_PRESENT) {   /* DXVA_ExtendedFormat in the control flags */
        DWORD c = v->control_flags;
        if (c >> 8 & 0xf) s.u32(MF_MT_VIDEO_CHROMA_SITING, c >> 8 & 0xf);
        if (c >> 12 & 7) s.u32(MF_MT_VIDEO_NOMINAL_RANGE, c >> 12 & 7);
        if (c >> 15 & 7) s.u32(MF_MT_YUV_MATRIX, c >> 15 & 7);
        if (c >> 18 & 0xf) s.u32(MF_MT_VIDEO_LIGHTING, c >> 18 & 0xf);
        if (c >> 22 & 0x1f) s.u32(MF_MT_VIDEO_PRIMARIES, c >> 22 & 0x1f);
        if (c >> 27 & 0x1f) s.u32(MF_MT_TRANSFER_FUNCTION, c >> 27 & 0x1f);
    }
    return s.hr;
}

static WINAPI HRESULT tt_MFInitMediaTypeFromVideoInfoHeader2(IMFMediaType_ *t, const VIDEOINFOHEADER2_ *v, UINT size, const GUID *sub)
{
    if (!t || !v || size < sizeof *v || !tt_mem_readable(v, size)) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 27, true)) return E_INVALIDARG;
    GUID sub_snap{};
    if (sub && !tt_peek_copy(&sub_snap, sub, sizeof sub_snap)) return E_POINTER;
    std::unique_ptr<tt::TryBuf> snap(new (std::nothrow) tt::TryBuf());
    if (!snap || !snap->resize(size)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap->data(), v, size)) return E_INVALIDARG;
    tt::UnwindUndo snap_u(snap.get(), delete_trybuf);
    const VIDEOINFOHEADER2_ *sv = (const VIDEOINFOHEADER2_ *)snap->data();
    DWORD px = 0, py = 0;
    DWORD height = sv->bmi.biHeight < 0 ? 0u - (DWORD)sv->bmi.biHeight : (DWORD)sv->bmi.biHeight;
    if (sv->aspect_x && sv->aspect_y && sv->bmi.biWidth && height)
        par_of(sv->aspect_x, sv->aspect_y, (DWORD)sv->bmi.biWidth, height, &px, &py);
    HRESULT hr = init_from_vih2(t, sv, sub ? &sub_snap : nullptr, px, py);
    if (hr >= 0 && size > sizeof *v) hr = set_blob_guest(t, MF_MT_USER_DATA, (const BYTE *)(sv + 1), size - (UINT)sizeof *v);
    return hr;
}

static HRESULT vih_to_vih2(const VIDEOINFOHEADER_ *v, VIDEOINFOHEADER2_ *v2)
{
    memset(v2, 0, sizeof *v2);
    v2->src = v->src; v2->dst = v->dst; v2->bitrate = v->bitrate; v2->error_rate = v->error_rate;
    v2->avg_time = v->avg_time; v2->bmi = v->bmi;
    return S_OK;
}

static WINAPI HRESULT tt_MFInitMediaTypeFromVideoInfoHeader(IMFMediaType_ *t, const VIDEOINFOHEADER_ *v, UINT size, const GUID *sub)
{
    if (!t || !v || size < sizeof *v || !tt_mem_readable(v, size)) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 27, true)) return E_INVALIDARG;
    GUID sub_snap{};
    if (sub && !tt_peek_copy(&sub_snap, sub, sizeof sub_snap)) return E_POINTER;
    std::unique_ptr<tt::TryBuf> snap(new (std::nothrow) tt::TryBuf());
    if (!snap || !snap->resize(size)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap->data(), v, size)) return E_INVALIDARG;
    tt::UnwindUndo snap_u(snap.get(), delete_trybuf);
    const VIDEOINFOHEADER_ *sv = (const VIDEOINFOHEADER_ *)snap->data();
    VIDEOINFOHEADER2_ v2;
    vih_to_vih2(sv, &v2);
    HRESULT hr = init_from_vih2(t, &v2, sub ? &sub_snap : nullptr, 1, 1);
    if (hr >= 0 && size > sizeof *v) hr = set_blob_guest(t, MF_MT_USER_DATA, (const BYTE *)(sv + 1), size - (UINT)sizeof *v);
    return hr;
}

static HRESULT apply_video_flags(IMFMediaType_ *t, ULONGLONG flags)
{
    HRESULT hr = S_OK;
    if (flags & PAN_SCAN_ENABLED) hr = t->SetUINT32(MF_MT_PAN_SCAN_ENABLED, 1);
    if (hr >= 0 && (flags & PAD_TO_MASK)) hr = t->SetUINT32(MF_MT_PAD_CONTROL_FLAGS, (UINT)(flags & PAD_TO_MASK));
    if (hr >= 0 && (flags & CONTENT_HINT_MASK)) hr = t->SetUINT32(MF_MT_SOURCE_CONTENT_HINT, (UINT)((flags & CONTENT_HINT_MASK) >> 2));
    if (hr >= 0 && (flags & (ANALOG_PROTECTED | DIGITALLY_PROTECTED)))
        hr = t->SetUINT32(MF_MT_DRM_FLAGS, (UINT)((flags & (ANALOG_PROTECTED | DIGITALLY_PROTECTED)) >> 5));
    return hr;
}

/* KS_VIDEOINFOHEADER has VIDEOINFOHEADER's layout */
static WINAPI HRESULT tt_MFCreateVideoMediaTypeFromVideoInfoHeader(const VIDEOINFOHEADER_ *v, DWORD size, DWORD par_x, DWORD par_y,
                                                                    DWORD interlace, ULONGLONG flags, const GUID *sub, IMFMediaType_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!v || size < sizeof *v || !par_x || !par_y || !tt_mem_readable(v, size)) return E_INVALIDARG;
    if (sub && !tt_mem_readable(sub, sizeof *sub)) return E_POINTER;
    VIDEOINFOHEADER2_ v2;
    vih_to_vih2(v, &v2);
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    hr = init_from_vih2(t, &v2, sub, par_x, par_y);
    if (hr >= 0 && interlace) hr = t->SetUINT32(MF_MT_INTERLACE_MODE, interlace);
    if (hr >= 0) hr = apply_video_flags(t, flags);
    if (hr >= 0 && size > sizeof *v) hr = t->SetBlob(MF_MT_USER_DATA, (const BYTE *)(v + 1), size - (UINT)sizeof *v);
    if (hr < 0) { t->Release(); return hr; }
    *out = t;
    return S_OK;
}

static void reduce_ratio64(uint64_t x, uint64_t y, DWORD *ox, DWORD *oy)
{
    if (!x || !y) { *ox = *oy = 1; return; }
    uint64_t a = x, b = y;
    while (b) { uint64_t t = a % b; a = b; b = t; }
    x /= a; y /= a;
    while (x > 0xFFFFFFFFu || y > 0xFFFFFFFFu) { x >>= 1; y >>= 1; }
    *ox = x ? (DWORD)x : 1; *oy = y ? (DWORD)y : 1;
}

/* the pixel aspect ratio of a picture aspect ratio (VIDEOINFOHEADER2) at a frame size, reduced; 1:1 when unknown */
static void par_of(DWORD ax, DWORD ay, DWORD w, DWORD h, DWORD *px, DWORD *py)
{
    reduce_ratio64((uint64_t)ax * h, (uint64_t)ay * w, px, py);
}

/* KS_VIDEOINFOHEADER2 has VIDEOINFOHEADER2's layout */
static WINAPI HRESULT tt_MFCreateVideoMediaTypeFromVideoInfoHeader2(const VIDEOINFOHEADER2_ *v, DWORD size, ULONGLONG flags, const GUID *sub,
                                                                     IMFMediaType_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!v || size < sizeof *v || !tt_mem_readable(v, size)) return E_INVALIDARG;
    if (sub && !tt_mem_readable(sub, sizeof *sub)) return E_POINTER;
    DWORD h = v->bmi.biHeight < 0 ? 0u - (DWORD)v->bmi.biHeight : (DWORD)v->bmi.biHeight, px, py;
    par_of(v->aspect_x, v->aspect_y, (DWORD)v->bmi.biWidth, h, &px, &py);
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    hr = init_from_vih2(t, v, sub, px, py);
    if (hr >= 0) hr = apply_video_flags(t, flags);
    if (hr >= 0 && size > sizeof *v) hr = t->SetBlob(MF_MT_USER_DATA, (const BYTE *)(v + 1), size - (UINT)sizeof *v);
    if (hr < 0) { t->Release(); return hr; }
    *out = t;
    return S_OK;
}

/* the subtype of a DIB: its FOURCC, or for BI_RGB/BI_BITFIELDS the RGB format of its bit count */
static WINAPI TT_NOSP bool dib_subtype(const BITMAPINFOHEADER_ *b, GUID *g)
{
    DWORD code;
    if (b->biCompression != 0 /* BI_RGB */ && b->biCompression != 3 /* BI_BITFIELDS */) code = b->biCompression;
    else switch (b->biBitCount) {
    case 1: code = 118 /* D3DFMT_A1 */; break;
    case 4: code = fcc('4','P','x','x'); break;
    case 8: code = D3DFMT_P8; break;
    /* BI_RGB 16 bit is 555. shortcut: BI_BITFIELDS is taken as 565 without reading the masks after the
     * header; read them (when size covers them) once a program sends 555 bit fields */
    case 16: code = b->biCompression == 0 ? D3DFMT_X1R5G5B5 : D3DFMT_R5G6B5; break;
    case 24: code = D3DFMT_R8G8B8; break;
    case 32: code = D3DFMT_X8R8G8B8; break;
    default: return false;
    }
    *g = mf_subtype(code);
    return true;
}

static WINAPI HRESULT tt_MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(const BITMAPINFOHEADER_ *b, UINT size, DWORD par_x, DWORD par_y,
                                                                       DWORD interlace, ULONGLONG flags, DWORD fps_num, DWORD fps_den,
                                                                       DWORD max_bitrate, IMFMediaType_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!b || size < sizeof *b || !par_x || !par_y || !tt_mem_readable(b, sizeof *b)) return E_INVALIDARG;
    GUID sub;
    if (!dib_subtype(b, &sub)) return MF_E_INVALIDMEDIATYPE;
    VIDEOINFOHEADER2_ v = {};
    v.bmi = *b;
    v.bitrate = max_bitrate;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    hr = init_from_vih2(t, &v, &sub, par_x, par_y);
    if (hr >= 0 && fps_num && fps_den) hr = t->SetUINT64(MF_MT_FRAME_RATE, (ULONGLONG)fps_num << 32 | fps_den);
    if (hr >= 0 && interlace) hr = t->SetUINT32(MF_MT_INTERLACE_MODE, interlace);
    if (hr >= 0) hr = apply_video_flags(t, flags);
    if (hr < 0) { t->Release(); return hr; }
    *out = t;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_MFCreateVideoMediaTypeFromBitMapInfoHeader(const BITMAPINFOHEADER_ *, DWORD, DWORD, DWORD,
                                                                     ULONGLONG, ULONGLONG, ULONGLONG, DWORD,
                                                                     IMFMediaType_ **out)
{
    /* Unimplemented on Windows (Vista..Win11 26100): returns E_FAIL; callers use *Ex. */
    if (out) tt_poke<false>(out, (IMFMediaType_ *)nullptr);
    return E_FAIL;
}

/* the size of a DIB's image; *known: whether its format is an uncompressed one Media Foundation knows */
static WINAPI TT_NOSP HRESULT tt_MFCalculateBitmapImageSize(const BITMAPINFOHEADER_ *b, UINT size, UINT *image, BOOL *known)
{
    if (!b || !image) return E_POINTER;
    if (size < sizeof *b) return E_INVALIDARG;
    BITMAPINFOHEADER_ hdr = {};
    if (!tt_peek_copy(&hdr, b, sizeof hdr)) return E_POINTER;
    if (!tt_mem_writable(image, sizeof *image) || (known && !tt_mem_writable(known, sizeof *known))) return E_POINTER;
    UINT img_val = 0;
    BOOL known_val = FALSE;
    if (!tt_poke_copy(image, &img_val, sizeof img_val)) return E_POINTER;
    if (known && !tt_poke_copy(known, &known_val, sizeof known_val)) return E_POINTER;
    DWORD h = hdr.biHeight < 0 ? 0u - (DWORD)hdr.biHeight : (DWORD)hdr.biHeight;
    GUID sub;
    HRESULT hr = S_OK;
    if (hdr.biCompression == 0 || hdr.biCompression == 3) {   /* BI_RGB, BI_BITFIELDS: DWORD-aligned rows, any bit count */
        if (hdr.biWidth < 0 || !hdr.biBitCount || hdr.biBitCount > 32) return E_INVALIDARG;
        uint64_t n = 0;
        if (!tt_dib_size((uint64_t)hdr.biWidth, (uint64_t)h, hdr.biBitCount, nullptr, &n, 0xFFFFFFFFu))
            return (HRESULT)0x80070216;   /* INTSAFE_E_ARITHMETIC_OVERFLOW */
        img_val = (UINT)n;
        if (!tt_poke_copy(image, &img_val, sizeof img_val)) return E_POINTER;
    } else if (dib_subtype(&hdr, &sub) && find_format(sub)) {
        if (hdr.biWidth < 0) return E_INVALIDARG;
        hr = tt_MFCalculateImageSize(&sub, (UINT)hdr.biWidth, h, &img_val);
        if (hr < 0) return hr;
        if (!tt_poke_copy(image, &img_val, sizeof img_val)) return E_POINTER;
    } else {
        return S_OK;   /* compressed: unknown */
    }
    known_val = TRUE;
    if (known && !tt_poke_copy(known, &known_val, sizeof known_val)) return E_POINTER;
    return hr;
}

/* the FOURCC or D3DFORMAT of an uncompressed format's subtype */
static WINAPI DWORD tt_MFGetUncompressedVideoFormat(const MFVIDEOFORMAT_ *f) { return f ? f->format.d1 : 0; }

/* ================================================================== DirectShow media types */

namespace {
TT_GUID(FORMAT_None_, 0x0f6417d6, 0xc318, 0x11d0, 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96);
TT_GUID(FORMAT_VideoInfo_, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_VideoInfo2_, 0xf72a76a0, 0xeb0a, 0x11d0, 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);
TT_GUID(FORMAT_MPEGVideo_, 0x05589f82, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_MPEG2Video_, 0xe06d80e3, 0xdb46, 0x11cf, 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea);
TT_GUID(FORMAT_MFVideoFormat_, 0xaed4ab2d, 0x7326, 0x43cb, 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d);
TT_GUID(FORMAT_DvInfo_, 0x05589f84, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(MEDIASUBTYPE_ARGB32_, 0x773c9ac0, 0x3274, 0x11d0, 0xb7, 0x24, 0x00, 0xaa, 0x00, 0x6c, 0x1a, 0x01);
TT_GUID(MEDIASUBTYPE_MPEG1Packet_, 0xe436eb80, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_MPEG1Payload_, 0xe436eb81, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MF_MT_MPEG_START_TIME_CODE_, 0x91f67885, 0x4333, 0x4280, 0x97, 0xcd, 0xbd, 0x5a, 0x6c, 0x03, 0xa0, 0x6e);
TT_GUID(MF_MT_MPEG2_FLAGS_, 0x31e3991d, 0xf701, 0x4b2f, 0xb4, 0x26, 0x8a, 0xe3, 0xbd, 0xa9, 0xe0, 0x4b);

struct AM_MEDIA_TYPE_ {
    GUID majortype, subtype;
    BOOL fixed_size, temporal_compression;
    ULONG sample_size;
    GUID formattype;
    tt::IUnknown *unk;
    ULONG cb_format;
    BYTE *format;
};
static_assert(sizeof(AM_MEDIA_TYPE_) == (TT_64 ? 88 : 72), "AM_MEDIA_TYPE layout");
struct MPEG1VIDEOINFO_ { VIDEOINFOHEADER_ hdr; DWORD start_time_code, cb_sequence_header; BYTE sequence_header[1]; };
struct MPEG2VIDEOINFO_ { VIDEOINFOHEADER2_ hdr; DWORD start_time_code, cb_sequence_header, profile, level, flags; DWORD sequence_header[1]; };
constexpr UINT MPEG1_HEADER = offsetof(MPEG1VIDEOINFO_, sequence_header), MPEG2_HEADER = offsetof(MPEG2VIDEOINFO_, sequence_header);
static_assert(MPEG1_HEADER == 96 && MPEG2_HEADER == 132, "MPEG1VIDEOINFO/MPEG2VIDEOINFO layouts");
static_assert(sizeof(MPEG1VIDEOINFO_) == 104 && sizeof(MPEG2VIDEOINFO_) == 136, "MPEG1VIDEOINFO/MPEG2VIDEOINFO sizes");
}   /* namespace */

/* the sequence header must lie inside the structure the caller sized */
static WINAPI HRESULT tt_MFInitMediaTypeFromMPEG1VideoInfo(IMFMediaType_ *t, const MPEG1VIDEOINFO_ *v, UINT size, const GUID *sub)
{
    if (!t || !v || size < MPEG1_HEADER) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 33, true) || !tt_mem_readable(v, size)) return E_INVALIDARG;
    GUID sub_loc = {};
    if (sub) {
        if (!tt_peek_copy(&sub_loc, sub, sizeof(sub_loc))) return E_POINTER;
        sub = &sub_loc;
    }
    MPEG1VIDEOINFO_ hdr = {};
    if (!tt_peek_copy(&hdr, v, MPEG1_HEADER)) return E_INVALIDARG;
    if (hdr.cb_sequence_header > size - MPEG1_HEADER) return E_INVALIDARG;
    std::unique_ptr<tt::TryBuf> seq;
    if (hdr.cb_sequence_header) {
        seq.reset(new (std::nothrow) tt::TryBuf());
        if (!seq || !seq->resize(hdr.cb_sequence_header)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(seq->data(), (const BYTE *)v + MPEG1_HEADER, hdr.cb_sequence_header)) return E_INVALIDARG;
    }
    tt::UnwindUndo seq_u(seq.get(), delete_trybuf);
    VIDEOINFOHEADER2_ v2;
    vih_to_vih2(&hdr.hdr, &v2);
    Setter s{ t };
    s.hr = init_from_vih2(t, &v2, sub, 1, 1);
    if (hdr.start_time_code) s.u32(MF_MT_MPEG_START_TIME_CODE_, hdr.start_time_code);
    if (seq && seq->size()) s.blob(MF_MT_MPEG_SEQUENCE_HEADER, seq->data(), (UINT)seq->size());
    return s.hr;
}
static WINAPI HRESULT tt_MFInitMediaTypeFromMPEG2VideoInfo(IMFMediaType_ *t, const MPEG2VIDEOINFO_ *v, UINT size, const GUID *sub)
{
    if (!t || !v || size < MPEG2_HEADER) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 33, true) || !tt_mem_readable(v, size)) return E_INVALIDARG;
    GUID sub_loc = {};
    if (sub) {
        if (!tt_peek_copy(&sub_loc, sub, sizeof(sub_loc))) return E_POINTER;
        sub = &sub_loc;
    }
    MPEG2VIDEOINFO_ hdr = {};
    if (!tt_peek_copy(&hdr, v, MPEG2_HEADER)) return E_INVALIDARG;
    if (hdr.cb_sequence_header > size - MPEG2_HEADER) return E_INVALIDARG;
    std::unique_ptr<tt::TryBuf> seq;
    if (hdr.cb_sequence_header) {
        seq.reset(new (std::nothrow) tt::TryBuf());
        if (!seq || !seq->resize(hdr.cb_sequence_header)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(seq->data(), (const BYTE *)v + MPEG2_HEADER, hdr.cb_sequence_header)) return E_INVALIDARG;
    }
    tt::UnwindUndo seq_u(seq.get(), delete_trybuf);
    Setter s{ t };
    s.hr = init_from_vih2(t, &hdr.hdr, sub, 1, 1);
    if (hdr.start_time_code) s.u32(MF_MT_MPEG_START_TIME_CODE_, hdr.start_time_code);
    if (seq && seq->size()) s.blob(MF_MT_MPEG_SEQUENCE_HEADER, seq->data(), (UINT)seq->size());
    if (hdr.profile) s.u32(MF_MT_MPEG2_PROFILE, hdr.profile);
    if (hdr.level) s.u32(MF_MT_MPEG2_LEVEL, hdr.level);
    if (hdr.flags) s.u32(MF_MT_MPEG2_FLAGS_, hdr.flags);
    return s.hr;
}

/* DirectShow's RGB subtypes have Media Foundation counterparts; every other subtype is the same GUID */
static GUID mf_subtype_of_am(const GUID &g)
{
    if (g == MEDIASUBTYPE_ARGB32_) return mf_subtype(D3DFMT_A8R8G8B8);
    if (g == MEDIASUBTYPE_ARGB1555_) return mf_subtype(25);
    if (g == MEDIASUBTYPE_ARGB4444_) return mf_subtype(26);
    if (g == MEDIASUBTYPE_A2R10G10B10_) return mf_subtype(D3DFMT_A2R10G10B10);
    if (g == MEDIASUBTYPE_A2B10G10R10_) return mf_subtype(D3DFMT_A2B10G10R10);
    const VideoFormat *f = find_format(g);
    return f ? mf_subtype(f->code) : g;
}

static GUID am_subtype_of_mf(const GUID &g)
{
    if (g == mf_subtype(D3DFMT_A8R8G8B8)) return MEDIASUBTYPE_ARGB32_;
    if (g == mf_subtype(25)) return MEDIASUBTYPE_ARGB1555_;
    if (g == mf_subtype(26)) return MEDIASUBTYPE_ARGB4444_;
    if (g == mf_subtype(D3DFMT_A2R10G10B10)) return MEDIASUBTYPE_A2R10G10B10_;
    if (g == mf_subtype(D3DFMT_A2B10G10R10)) return MEDIASUBTYPE_A2B10G10R10_;
    static const struct { DWORD code; DWORD ds_d1; } rgb_map[] = {
        { 118, 0xe436eb78 }, { fcc('4','P','x','x'), 0xe436eb79 },
        { D3DFMT_P8, 0xe436eb7a }, { D3DFMT_R5G6B5, 0xe436eb7b }, { D3DFMT_X1R5G5B5, 0xe436eb7c },
        { D3DFMT_R8G8B8, 0xe436eb7d }, { D3DFMT_X8R8G8B8, 0xe436eb7e },
    };
    for (const auto &m : rgb_map) {
        if (g == mf_subtype(m.code)) {
            GUID ds = { m.ds_d1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            return ds;
        }
    }
    return g;
}

static void *am_co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
static void am_co_free(void *p) { if (p) tt_CoTaskMemFree(p); }

static void fill_vih_common(RECT_ *src, RECT_ *dst, DWORD *bitrate, DWORD *err_rate, LONGLONG *avg_time,
                            BITMAPINFOHEADER_ *bmi, const GUID &sub, IMFMediaType_ *t)
{
    MFRatio_ fs = {}, fps = {};
    get_ratio(t, MF_MT_FRAME_SIZE, &fs);
    get_ratio(t, MF_MT_FRAME_RATE, &fps);
    *bitrate = get_u32(t, MF_MT_AVG_BITRATE);
    *err_rate = get_u32(t, MF_MT_AVG_BIT_ERROR_RATE);
    ULONGLONG atpf = 0;
    if (fps.num && fps.den) tt_MFFrameRateToAverageTimePerFrame(fps.num, fps.den, &atpf);
    *avg_time = (LONGLONG)atpf;
    src->left = src->top = 0; src->right = (LONG)fs.num; src->bottom = (LONG)fs.den;
    *dst = *src;
    const VideoFormat *vf = find_format(sub);
    bmi->biSize = sizeof(BITMAPINFOHEADER_);
    bmi->biWidth = (LONG)fs.num;
    bmi->biHeight = (LONG)fs.den;
    if (vf && !vf->yuv) {
        UINT stride = 0;
        if (mf_get_u32(t, MF_MT_DEFAULT_STRIDE, &stride) >= 0 && (INT)stride > 0)
            bmi->biHeight = (LONG)(0u - fs.den);   /* positive stride = top-down RGB DIB */
    }
    bmi->biPlanes = 1;
    bmi->biBitCount = vf ? vf->bpp : 0;
    if (vf && !vf->yuv && vf->code != 26 && vf->code != D3DFMT_A2R10G10B10 && vf->code != D3DFMT_A2B10G10R10) {
        bmi->biCompression = (vf->code == D3DFMT_R5G6B5) ? 3u /* BI_BITFIELDS */ : 0u /* BI_RGB */;
    } else {
        bmi->biCompression = sub.d1;
    }
    UINT img = get_u32(t, MF_MT_SAMPLE_SIZE);
    if (!img && vf && fs.num && fs.den) tt_MFCalculateImageSize(&sub, fs.num, fs.den, &img);
    bmi->biSizeImage = img;
}

static HRESULT init_am_video(AM_MEDIA_TYPE_ *am, IMFMediaType_ *t)
{
    static const GUID null_guid = {};
    if (am->formattype == FORMAT_WaveFormatEx) return E_INVALIDARG;
    if (am->formattype == FORMAT_MFVideoFormat_) {
        void *vf = nullptr; UINT sz = 0;
        HRESULT hr = tt_mf_video_format(t, &vf, &sz);
        if (hr < 0) return hr;
        am->format = (BYTE *)vf;
        am->cb_format = sz;
        return S_OK;
    }
    if (am->formattype == null_guid) {
        if (am->subtype == MEDIASUBTYPE_MPEG1Payload_ || am->subtype == MEDIASUBTYPE_MPEG1Packet_)
            am->formattype = FORMAT_MPEGVideo_;
        else if (am->subtype == MFVideoFormat_MPEG2)
            am->formattype = FORMAT_MPEG2Video_;
        else
            am->formattype = FORMAT_VideoInfo_;
    }
    const VideoFormat *vf = find_format(am->subtype);
    UINT extra = 0;
    uint64_t total = 0;
    if (am->formattype == FORMAT_VideoInfo_) {
        if (mf_get_blob_size(t, MF_MT_USER_DATA, &extra) < 0) extra = 0;
        total = sizeof(VIDEOINFOHEADER_) + (uint64_t)extra;
    } else if (am->formattype == FORMAT_VideoInfo2_) {
        if (mf_get_blob_size(t, MF_MT_USER_DATA, &extra) < 0) extra = 0;
        total = sizeof(VIDEOINFOHEADER2_) + (uint64_t)extra;
    } else if (am->formattype == FORMAT_MPEGVideo_) {
        if (mf_get_blob_size(t, MF_MT_MPEG_SEQUENCE_HEADER, &extra) < 0) extra = 0;
        uint64_t need = MPEG1_HEADER + (uint64_t)extra;
        total = need > sizeof(MPEG1VIDEOINFO_) ? need : sizeof(MPEG1VIDEOINFO_);
    } else if (am->formattype == FORMAT_MPEG2Video_) {
        if (mf_get_blob_size(t, MF_MT_MPEG_SEQUENCE_HEADER, &extra) < 0) extra = 0;
        uint64_t need = MPEG2_HEADER + (uint64_t)extra;
        total = need > sizeof(MPEG2VIDEOINFO_) ? need : sizeof(MPEG2VIDEOINFO_);
    } else {
        am->formattype = null_guid;
        return S_OK;
    }
    if (total > 0xFFFFFFFFu) return E_OUTOFMEMORY;
    BYTE *buf = (BYTE *)am_co_alloc((size_t)total);
    if (!buf) return E_OUTOFMEMORY;
    tt::UnwindUndo buf_undo(buf, [](void *p) { if (p && !tt_unwind_ending) am_co_free(p); });
    memset(buf, 0, (size_t)total);

    auto fill_vih2_extra = [&](VIDEOINFOHEADER2_ *v2) {
        MFRatio_ fs = {}, par = { 1, 1 };
        get_ratio(t, MF_MT_FRAME_SIZE, &fs);
        get_ratio(t, MF_MT_PIXEL_ASPECT_RATIO, &par);
        if (!par.num || !par.den) { par.num = 1; par.den = 1; }
        if (fs.num && fs.den)
            reduce_ratio64((uint64_t)fs.num * par.num, (uint64_t)fs.den * par.den, &v2->aspect_x, &v2->aspect_y);
        else
            reduce_ratio64(par.num, par.den, &v2->aspect_x, &v2->aspect_y);
        UINT il = get_u32(t, MF_MT_INTERLACE_MODE);
        if (il == INTERLACE_MIXED) v2->interlace_flags = AMINTERLACE_IsInterlaced | AMINTERLACE_DisplayModeBobOrWeave;
        else if (il && il != INTERLACE_PROGRESSIVE) v2->interlace_flags = AMINTERLACE_IsInterlaced;
    };

    HRESULT bhr = S_OK;
    if (am->formattype == FORMAT_VideoInfo_) {
        VIDEOINFOHEADER_ *v = (VIDEOINFOHEADER_ *)buf;
        fill_vih_common(&v->src, &v->dst, &v->bitrate, &v->error_rate, &v->avg_time, &v->bmi, am->subtype, t);
        if (extra) {
            bhr = mf_get_blob(t, MF_MT_USER_DATA, buf + sizeof(VIDEOINFOHEADER_), extra);
            if (bhr >= 0) v->bmi.biSize += extra;
        }
    } else if (am->formattype == FORMAT_VideoInfo2_) {
        VIDEOINFOHEADER2_ *v2 = (VIDEOINFOHEADER2_ *)buf;
        fill_vih_common(&v2->src, &v2->dst, &v2->bitrate, &v2->error_rate, &v2->avg_time, &v2->bmi, am->subtype, t);
        fill_vih2_extra(v2);
        if (extra) {
            bhr = mf_get_blob(t, MF_MT_USER_DATA, buf + sizeof(VIDEOINFOHEADER2_), extra);
            if (bhr >= 0) v2->bmi.biSize += extra;
        }
    } else if (am->formattype == FORMAT_MPEGVideo_) {
        MPEG1VIDEOINFO_ *m1 = (MPEG1VIDEOINFO_ *)buf;
        fill_vih_common(&m1->hdr.src, &m1->hdr.dst, &m1->hdr.bitrate, &m1->hdr.error_rate, &m1->hdr.avg_time, &m1->hdr.bmi, am->subtype, t);
        m1->start_time_code = get_u32(t, MF_MT_MPEG_START_TIME_CODE_);
        m1->cb_sequence_header = extra;
        if (extra) bhr = mf_get_blob(t, MF_MT_MPEG_SEQUENCE_HEADER, m1->sequence_header, extra);
    } else if (am->formattype == FORMAT_MPEG2Video_) {
        MPEG2VIDEOINFO_ *m2 = (MPEG2VIDEOINFO_ *)buf;
        fill_vih_common(&m2->hdr.src, &m2->hdr.dst, &m2->hdr.bitrate, &m2->hdr.error_rate, &m2->hdr.avg_time, &m2->hdr.bmi, am->subtype, t);
        fill_vih2_extra(&m2->hdr);
        m2->start_time_code = get_u32(t, MF_MT_MPEG_START_TIME_CODE_);
        m2->profile = get_u32(t, MF_MT_MPEG2_PROFILE);
        m2->level = get_u32(t, MF_MT_MPEG2_LEVEL);
        m2->flags = get_u32(t, MF_MT_MPEG2_FLAGS_);
        m2->cb_sequence_header = extra;
        if (extra) bhr = mf_get_blob(t, MF_MT_MPEG_SEQUENCE_HEADER, (BYTE *)m2->sequence_header, extra);
    }
    buf_undo.end();
    if (bhr < 0) { am_co_free(buf); return bhr; }
    am->format = buf;
    am->cb_format = (ULONG)total;
    am->subtype = am_subtype_of_mf(am->subtype);
    am->fixed_size = vf ? TRUE : FALSE;
    am->temporal_compression = vf ? FALSE : TRUE;
    return S_OK;
}

static WINAPI HRESULT tt_MFInitAMMediaTypeFromMFMediaType(IMFMediaType_ *t, GUID format, AM_MEDIA_TYPE_ *am)
{
    if (!t || !am || !tt_mem_writable(am, sizeof(*am))) return E_INVALIDARG;
    if (!tt_probe_com_iface(t, 34, true)) return E_INVALIDARG;
    AM_MEDIA_TYPE_ loc = {};
    loc.formattype = format;
    HRESULT hr;
    { tt::AppCall app; hr = t->GetMajorType(&loc.majortype); }
    if (hr >= 0) hr = mf_get_guid(t, MF_MT_SUBTYPE, &loc.subtype);
    if (hr < 0) {
        AM_MEDIA_TYPE_ zero_am = {};
        zero_am.formattype = format;
        (void)tt_poke_copy(am, &zero_am, sizeof zero_am);
        return hr;
    }

    loc.temporal_compression = !get_u32(t, MF_MT_ALL_SAMPLES_INDEPENDENT);
    loc.fixed_size = get_u32(t, MF_MT_FIXED_SIZE_SAMPLES) ? TRUE : FALSE;
    loc.sample_size = get_u32(t, MF_MT_SAMPLE_SIZE);

    if (loc.majortype == MFMediaType_Audio) {
        static const GUID null_guid = {};
        if (!(format == null_guid) && !(format == FORMAT_WaveFormatEx)) return E_INVALIDARG;
        typedef HRESULT (WINAPI *wfx_t)(IMFMediaType_ *, void **, UINT *, UINT);
        static void *to_wfx_s;
        const wfx_t to_wfx = (wfx_t)tt_cached_builtin(&to_wfx_s, "mfplat", "MFCreateWaveFormatExFromMFMediaType");
        void *wfx = nullptr; UINT cb = 0;
        hr = to_wfx ? to_wfx(t, &wfx, &cb, 0) : E_FAIL;
        if (hr >= 0) {
            loc.formattype = FORMAT_WaveFormatEx;
            loc.format = (BYTE *)wfx;
            loc.cb_format = cb;
        }
    } else if (loc.majortype == MFMediaType_Video) {
        hr = init_am_video(&loc, t);
    } else {
        static const GUID null_guid = {};
        if (format == null_guid || format == FORMAT_None_) {
            loc.formattype = format;
            hr = S_OK;
        } else {
            hr = E_INVALIDARG;
        }
    }
    if (hr < 0) {
        am_co_free(loc.format);
        loc.format = nullptr;
        loc.cb_format = 0;
    }
    if (!tt_poke_copy(am, &loc, sizeof(loc))) {
        am_co_free(loc.format);
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_MFCreateAMMediaTypeFromMFMediaType(IMFMediaType_ *t, GUID format, AM_MEDIA_TYPE_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!t || !tt_probe_com_iface(t, 34, true)) return E_INVALIDARG;
    AM_MEDIA_TYPE_ *mt = (AM_MEDIA_TYPE_ *)am_co_alloc(sizeof(AM_MEDIA_TYPE_));
    if (!mt) return E_OUTOFMEMORY;
    tt::UnwindUndo mt_undo(mt, [](void *p) { if (p && !tt_unwind_ending) am_co_free(p); });
    HRESULT hr = tt_MFInitAMMediaTypeFromMFMediaType(t, format, mt);
    mt_undo.end();
    if (hr < 0) { am_co_free(mt); return hr; }
    *out = mt;
    return S_OK;
}

static inline __attribute__((always_inline)) bool mf_peek_field(const BYTE *block, size_t off, void *dst, size_t n)
{
    uintptr_t a = (uintptr_t)block, p = a + off;
    return p >= a && tt_probe_peek_copy(dst, (const void *)p, n);
}

/* Validate that a DirectShow/MF format block buffer is large enough and self-consistent. Windows 11: GUID_NULL
 * (no format type) takes any block, an unknown format type is MF_E_UNSUPPORTED_FORMAT. */
static WINAPI TT_NOSP HRESULT tt_MFValidateMediaTypeSize(GUID format_type, BYTE *block, UINT32 size)
{
    static const GUID null_guid = {};
    if (size && !block) return E_INVALIDARG;
    if (format_type == null_guid) return S_OK;
    if (format_type == FORMAT_None_) return size == 0 ? S_OK : MF_E_INVALIDMEDIATYPE;
    if (!block) return MF_E_INVALIDMEDIATYPE;

    if (format_type == FORMAT_WaveFormatEx) {
        if (size < 16) return MF_E_INVALIDMEDIATYPE;
        WORD tag = 0;
        if (!mf_peek_field(block, 0, &tag, 2)) return E_POINTER;
        if (tag == 1 /* WAVE_FORMAT_PCM */ && size == 16) return S_OK;
        if (size < 18) return MF_E_INVALIDMEDIATYPE;
        WORD extra = 0;
        if (!mf_peek_field(block, 16, &extra, 2)) return E_POINTER;
        return extra <= size - 18 ? S_OK : MF_E_INVALIDMEDIATYPE;
    }
    if (format_type == FORMAT_VideoInfo_) {
        if (size < sizeof(VIDEOINFOHEADER_)) return MF_E_INVALIDMEDIATYPE;
        DWORD bisz = 0;
        if (!mf_peek_field(block, offsetof(VIDEOINFOHEADER_, bmi), &bisz, 4)) return E_POINTER;
        if (bisz < sizeof(BITMAPINFOHEADER_) || bisz > size - offsetof(VIDEOINFOHEADER_, bmi)) return MF_E_INVALIDMEDIATYPE;
        return S_OK;
    }
    if (format_type == FORMAT_VideoInfo2_) {
        if (size < sizeof(VIDEOINFOHEADER2_)) return MF_E_INVALIDMEDIATYPE;
        DWORD bisz = 0;
        if (!mf_peek_field(block, offsetof(VIDEOINFOHEADER2_, bmi), &bisz, 4)) return E_POINTER;
        if (bisz < sizeof(BITMAPINFOHEADER_) || bisz > size - offsetof(VIDEOINFOHEADER2_, bmi)) return MF_E_INVALIDMEDIATYPE;
        return S_OK;
    }
    if (format_type == FORMAT_MPEGVideo_) {
        if (size < MPEG1_HEADER) return MF_E_INVALIDMEDIATYPE;
        DWORD cb_seq = 0;
        if (!mf_peek_field(block, offsetof(MPEG1VIDEOINFO_, cb_sequence_header), &cb_seq, 4)) return E_POINTER;
        return cb_seq <= size - MPEG1_HEADER ? S_OK : MF_E_INVALIDMEDIATYPE;
    }
    if (format_type == FORMAT_MPEG2Video_) {
        if (size < MPEG2_HEADER) return MF_E_INVALIDMEDIATYPE;
        DWORD cb_seq = 0;
        if (!mf_peek_field(block, offsetof(MPEG2VIDEOINFO_, cb_sequence_header), &cb_seq, 4)) return E_POINTER;
        return cb_seq <= size - MPEG2_HEADER ? S_OK : MF_E_INVALIDMEDIATYPE;
    }
    if (format_type == FORMAT_MFVideoFormat_) {
        if (size < sizeof(MFVIDEOFORMAT_)) return MF_E_INVALIDMEDIATYPE;
        DWORD fsz = 0, pal = 0;
        if (!mf_peek_field(block, 0, &fsz, 4) ||
            !mf_peek_field(block, offsetof(MFVIDEOFORMAT_, surface.palette_entries), &pal, 4))
            return E_POINTER;
        if (fsz < sizeof(MFVIDEOFORMAT_) || fsz > size) return MF_E_INVALIDMEDIATYPE;
        if (PALETTE_OFFSET + ((uint64_t)pal + 1) * 4 > fsz) return MF_E_INVALIDMEDIATYPE;
        return S_OK;
    }
    if (format_type == FORMAT_DvInfo_) {
        return size >= 32 ? S_OK : MF_E_INVALIDMEDIATYPE;
    }
    return (HRESULT)0xC00D3E98;   /* MF_E_UNSUPPORTED_FORMAT */
}

/* ================================================================== IEEE 754 FP16 <-> FP32 */

static uint32_t fp16_to_f32_bits(uint16_t h)
{
    uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    uint32_t exp = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x3FFu;
    if (exp == 0) {
        if (mant == 0) return sign;
        uint32_t e = 113u;   /* 127 - 14 */
        while ((mant & 0x400u) == 0) { mant <<= 1; e--; }
        return sign | (e << 23) | ((mant & 0x3FFu) << 13);
    }
    if (exp == 31u) {
        if (mant == 0) return sign | 0x7F800000u;
        return sign | 0x7FC00000u | (mant << 13);   /* quiet NaN preserving payload */
    }
    return sign | ((exp + 112u) << 23) | (mant << 13);
}

static uint16_t f32_to_fp16_bits(uint32_t f)
{
    uint16_t sign = (uint16_t)((f >> 16) & 0x8000u);
    int exp = (int)((f >> 23) & 0xFFu) - 127;
    uint32_t mant = f & 0x7FFFFFu;
    if (exp == 128) {
        if (mant == 0) return (uint16_t)(sign | 0x7C00u);
        return (uint16_t)(sign | 0x7E00u | (uint16_t)(mant >> 13));
    }
    if (exp > 15) return (uint16_t)(sign | 0x7C00u);
    if (exp >= -14) {
        uint32_t half_mant = mant >> 13;
        uint32_t round_bit = mant & 0x1000u;
        uint32_t sticky = mant & 0x0FFFu;
        if (round_bit && (sticky || (half_mant & 1u))) {
            half_mant++;
            if (half_mant == 0x400u) { half_mant = 0; exp++; }
        }
        if (exp > 15) return (uint16_t)(sign | 0x7C00u);
        return (uint16_t)(sign | (uint16_t)((exp + 15) << 10) | (uint16_t)half_mant);
    }
    if (exp >= -25) {
        uint32_t full = mant | 0x800000u;
        int shift = (-14 - exp) + 13;   /* 14..24 */
        uint32_t half_mant = full >> shift;
        uint32_t rem = full & ((1u << shift) - 1u);
        uint32_t halfway = 1u << (shift - 1);
        if (rem > halfway || (rem == halfway && (half_mant & 1u))) half_mant++;
        return (uint16_t)(sign | (uint16_t)half_mant);
    }
    return sign;
}

static WINAPI TT_NOSP HRESULT tt_MFConvertFromFP16Array(float *dest, const WORD *src, DWORD count)
{
    if (!dest || !src) return E_POINTER;
    if (!count) return S_OK;
    if (!tt_probe_read_array(src, count, sizeof(WORD)) || !tt_probe_write_array(dest, count, sizeof(float))) return E_POINTER;
    WORD sbuf[256];
    uint32_t dbuf[256];
    for (DWORD off = 0; off < count; ) {
        DWORD ch = (count - off) < 256u ? (count - off) : 256u;
        if (!tt_peek_copy(sbuf, src + off, (size_t)ch * sizeof(WORD))) return E_POINTER;
        for (DWORD i = 0; i < ch; i++) dbuf[i] = fp16_to_f32_bits(sbuf[i]);
        if (!tt_poke_copy(dest + off, dbuf, (size_t)ch * sizeof(float))) return E_POINTER;
        off += ch;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFConvertToFP16Array(WORD *dest, const float *src, DWORD count)
{
    if (!dest || !src) return E_POINTER;
    if (!count) return S_OK;
    if (!tt_probe_read_array(src, count, sizeof(float)) || !tt_probe_write_array(dest, count, sizeof(WORD))) return E_POINTER;
    uint32_t sbuf[256];
    WORD dbuf[256];
    for (DWORD off = 0; off < count; ) {
        DWORD ch = (count - off) < 256u ? (count - off) : 256u;
        if (!tt_peek_copy(sbuf, src + off, (size_t)ch * sizeof(float))) return E_POINTER;
        for (DWORD i = 0; i < ch; i++) dbuf[i] = f32_to_fp16_bits(sbuf[i]);
        if (!tt_poke_copy(dest + off, dbuf, (size_t)ch * sizeof(WORD))) return E_POINTER;
        off += ch;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MFInitMediaTypeFromAMMediaType(IMFMediaType_ *t, const AM_MEDIA_TYPE_ *am)
{
    AM_MEDIA_TYPE_ snap{};
    if (!t || !am || !tt_peek_copy(&snap, am, sizeof snap)) return E_POINTER;
    if (!tt_probe_com_iface(t, 27, true)) return E_INVALIDARG;
    if (snap.cb_format && !snap.format) return E_INVALIDARG;
    /* the type is cleared only once the format is accepted (the VIH, MPEG and WAVEFORMATEX inits clear it) */
    const GUID &ft = snap.formattype;
    const BYTE *f = snap.format;
    const UINT n = snap.cb_format;
    HRESULT hr;
    if (snap.majortype == MFMediaType_Video) {
        GUID sub = mf_subtype_of_am(snap.subtype);
        if (ft == FORMAT_VideoInfo_ && n >= sizeof(VIDEOINFOHEADER_)) hr = tt_MFInitMediaTypeFromVideoInfoHeader(t, (const VIDEOINFOHEADER_ *)f, n, &sub);
        else if (ft == FORMAT_VideoInfo2_ && n >= sizeof(VIDEOINFOHEADER2_)) hr = tt_MFInitMediaTypeFromVideoInfoHeader2(t, (const VIDEOINFOHEADER2_ *)f, n, &sub);
        else if (ft == FORMAT_MPEGVideo_ && n >= MPEG1_HEADER) hr = tt_MFInitMediaTypeFromMPEG1VideoInfo(t, (const MPEG1VIDEOINFO_ *)f, n, &sub);
        else if (ft == FORMAT_MPEG2Video_ && n >= MPEG2_HEADER) hr = tt_MFInitMediaTypeFromMPEG2VideoInfo(t, (const MPEG2VIDEOINFO_ *)f, n, &sub);
        else if (ft == FORMAT_MFVideoFormat_ && n >= sizeof(MFVIDEOFORMAT_)) { { tt::AppCall app; t->DeleteAllItems(); } hr = tt_MFInitMediaTypeFromMFVideoFormat(t, (const MFVIDEOFORMAT_ *)f, n); }
        else return MF_E_INVALIDMEDIATYPE;   /* a format block this major type does not take */
    } else if (snap.majortype == MFMediaType_Audio) {
        if (ft == FORMAT_WaveFormatEx && n >= 16 /* PCMWAVEFORMAT */) {
            if (!tt_mem_readable(f, n)) return E_INVALIDARG;
            if (!tt::can_alloc_hw(n)) return E_OUTOFMEMORY;
            std::unique_ptr<tt::TryBuf> fsnap(new (std::nothrow) tt::TryBuf());
            if (!fsnap) return E_OUTOFMEMORY;
            tt::UnwindUndo fsnap_u(fsnap.get(), delete_trybuf);
            if (!fsnap->append(f, n)) return E_OUTOFMEMORY;
            hr = init_from_wfx(t, fsnap->data(), n);
        } else if (ft == GUID{}) {   /* no format block: the types alone */
            { tt::AppCall app; t->DeleteAllItems(); }
            Setter s{ t };
            s.guid(MF_MT_MAJOR_TYPE, snap.majortype);
            s.guid(MF_MT_SUBTYPE, snap.subtype);
            s.guid(MF_MT_AM_FORMAT_TYPE, ft);
            s.u32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
            hr = s.hr;
        } else return MF_E_INVALIDMEDIATYPE;
    } else return MF_E_INVALIDMEDIATYPE;
    if (hr < 0) return hr;
    Setter s{ t };
    UINT32 v;
    HRESULT ghr;
    if (!snap.temporal_compression) {
        ghr = mf_get_u32(t, MF_MT_ALL_SAMPLES_INDEPENDENT, &v);
        if (ghr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (ghr < 0) s.u32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    }
    if (snap.fixed_size) {
        ghr = mf_get_u32(t, MF_MT_FIXED_SIZE_SAMPLES, &v);
        if (ghr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (ghr < 0) s.u32(MF_MT_FIXED_SIZE_SAMPLES, 1);
    }
    if (snap.sample_size) {
        ghr = mf_get_u32(t, MF_MT_SAMPLE_SIZE, &v);
        if (ghr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (ghr < 0) s.u32(MF_MT_SAMPLE_SIZE, snap.sample_size);
    }
    return s.hr;
}

static WINAPI HRESULT tt_MFCreateMediaTypeFromRepresentation(GUID repr, void *data, IMFMediaType_ **out)
{
    bool is_am = repr == AM_MEDIA_TYPE_REPRESENTATION;
    bool is_vih = repr == FORMAT_VideoInfo_;
    bool is_vih2 = repr == FORMAT_VideoInfo2_;
    bool is_wfx = repr == FORMAT_WaveFormatEx;
    bool is_mfvf = repr == FORMAT_MFVideoFormat_;
    IMFMediaType_ *null_t = nullptr;
    if (out && (!tt_mem_writable(out, sizeof(*out)) || !tt_poke_copy(out, &null_t, sizeof null_t))) return E_POINTER;
    if (!is_am && !is_vih && !is_vih2 && !is_wfx && !is_mfvf) {
        return MF_E_UNSUPPORTED_REPRESENTATION;
    }
    if (!data || !out) {
        return E_INVALIDARG;
    }
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    if (is_am) {
        AM_MEDIA_TYPE_ am;
        if (!tt_mem_readable(data, sizeof(AM_MEDIA_TYPE_)) || !tt_peek_copy(&am, data, sizeof am)) { hr = E_INVALIDARG; }
        else {
            hr = tt_MFInitMediaTypeFromAMMediaType(t, &am);
        }
    } else if (is_vih) {
        VIDEOINFOHEADER_ vih;
        if (!tt_mem_readable(data, sizeof(VIDEOINFOHEADER_)) || !tt_peek_copy(&vih, data, sizeof vih)) { hr = E_INVALIDARG; }
        else {
            GUID sub = {};
            const GUID *psub = nullptr;
            if (vih.bmi.biCompression && vih.bmi.biCompression != 3 /* BI_BITFIELDS */) { sub = mf_subtype(vih.bmi.biCompression); psub = &sub; }
            hr = tt_MFInitMediaTypeFromVideoInfoHeader(t, &vih, (UINT)sizeof vih, psub);
        }
    } else if (is_vih2) {
        VIDEOINFOHEADER2_ vih2;
        if (!tt_mem_readable(data, sizeof(VIDEOINFOHEADER2_)) || !tt_peek_copy(&vih2, data, sizeof vih2)) { hr = E_INVALIDARG; }
        else {
            GUID sub = {};
            const GUID *psub = nullptr;
            if (vih2.bmi.biCompression && vih2.bmi.biCompression != 3 /* BI_BITFIELDS */) { sub = mf_subtype(vih2.bmi.biCompression); psub = &sub; }
            hr = tt_MFInitMediaTypeFromVideoInfoHeader2(t, &vih2, (UINT)sizeof vih2, psub);
        }
    } else if (is_wfx) {
        WORD tag = 0, extra = 0;
        if (!tt_mem_readable(data, 16) || !tt_peek_copy(&tag, data, sizeof tag)) { hr = E_INVALIDARG; }
        else {
            UINT sz = 16;   /* PCMWAVEFORMAT */
            bool ok = true;
            if (tag != 1 /* WAVE_FORMAT_PCM */) {
                if (!tt_mem_readable(data, 18) || !tt_peek_copy(&extra, (const BYTE *)data + 16, sizeof extra)) ok = false;
                else sz = (UINT)(18u + extra);
            }
            if (!ok || !tt_mem_readable(data, sz)) {
                hr = E_INVALIDARG;
            } else {
                tt::TryBuf snap;
                if (!snap.resize(sz)) hr = E_OUTOFMEMORY;
                else if (!tt_peek_copy(snap.data(), data, sz)) hr = E_INVALIDARG;
                else hr = init_from_wfx(t, snap.data(), sz);
            }
        }
    } else {   /* FORMAT_MFVideoFormat */
        DWORD sz = 0;
        if (!tt_mem_readable(data, sizeof sz) || !tt_peek_copy(&sz, data, sizeof sz)) {
            hr = E_INVALIDARG;
        } else {
            asm volatile("" : "+r"(sz));
            if (sz < sizeof(MFVIDEOFORMAT_) || !tt_mem_readable(data, sz)) {
                hr = E_INVALIDARG;
            } else if (!tt::can_alloc_hw(sz)) {
                hr = E_OUTOFMEMORY;
            } else {
                tt::TryBuf snap;
                if (!snap.resize(sz)) hr = E_OUTOFMEMORY;
                else if (!tt_peek_copy(snap.data(), data, sz)) hr = E_INVALIDARG;
                else hr = tt_MFInitMediaTypeFromMFVideoFormat(t, (const MFVIDEOFORMAT_ *)snap.data(), sz);
            }
        }
    }
    if (hr < 0) { t->Release(); return hr; }
    if (!tt_poke_copy(out, &t, sizeof t)) { t->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== the platform heap */

static WINAPI TT_NOSP void *tt_MFHeapAlloc(size_t size, ULONG flags, char *file, int line, int type)
{
    (void)file; (void)line; (void)type;
    return tt_heap_alloc_ms(size, (flags & 8 /* HEAP_ZERO_MEMORY */) != 0);
}
static WINAPI TT_NOSP void tt_MFHeapFree(void *p) { tt_heap_free_ms(p); }

/* ================================================================== EVR video sample, mixer and presenter */

/* Interfaces Titania may call on application objects (IMFTopologyServiceLookup) live outside anonymous namespace */
struct IMFTopologyServiceLookup_ : tt::IUnknown {
    virtual HRESULT WINAPI LookupService(DWORD type, DWORD idx, const GUID &service, const GUID &iid, void **objs, DWORD *count) = 0;
};
struct IMFTopologyServiceLookupClient_ : tt::IUnknown {
    virtual HRESULT WINAPI InitServicePointers(IMFTopologyServiceLookup_ *lookup) = 0;
    virtual HRESULT WINAPI ReleaseServicePointers() = 0;
};
struct IMFVideoDeviceID_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDeviceID(GUID *id) = 0;
};
struct IMFVideoMixerControl_ : tt::IUnknown {
    virtual HRESULT WINAPI SetStreamZOrder(DWORD id, DWORD z) = 0;
    virtual HRESULT WINAPI GetStreamZOrder(DWORD id, DWORD *z) = 0;
    virtual HRESULT WINAPI SetStreamOutputRect(DWORD id, const MFVideoNormalizedRect_ *rc) = 0;
    virtual HRESULT WINAPI GetStreamOutputRect(DWORD id, MFVideoNormalizedRect_ *rc) = 0;
};
struct IMFVideoMixerControl2_ : IMFVideoMixerControl_ {
    virtual HRESULT WINAPI SetMixingPrefs(DWORD flags) = 0;
    virtual HRESULT WINAPI GetMixingPrefs(DWORD *flags) = 0;
};
struct IMFVideoPositionMapper_ : tt::IUnknown {
    virtual HRESULT WINAPI MapOutputCoordinateToInputStream(float x_out, float y_out, DWORD out_idx, DWORD in_idx, float *x_in, float *y_in) = 0;
};
struct IMFVideoPresenter_ : IMFClockStateSink_ {
    virtual HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) = 0;
    virtual HRESULT WINAPI GetCurrentMediaType(IMFFormatMediaType_ **type) = 0;
};
struct IDirectXVideoMemoryConfiguration_evr : tt::IUnknown {
    virtual HRESULT WINAPI GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type) = 0;
    virtual HRESULT WINAPI SetSurfaceType(DWORD type) = 0;
};
struct IMFVideoMixerBitmap_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAlphaBitmap(const void *bitmap) = 0;
    virtual HRESULT WINAPI ClearAlphaBitmap() = 0;
    virtual HRESULT WINAPI UpdateAlphaBitmapParameters(const void *params) = 0;
    virtual HRESULT WINAPI GetAlphaBitmapParameters(void *params) = 0;
};
struct IMFVideoProcessor_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAvailableVideoProcessorModes(UINT *count, GUID **modes) = 0;
    virtual HRESULT WINAPI GetVideoProcessorCaps(GUID *mode, void *caps) = 0;
    virtual HRESULT WINAPI GetVideoProcessorMode(GUID *mode) = 0;
    virtual HRESULT WINAPI SetVideoProcessorMode(GUID *mode) = 0;
    virtual HRESULT WINAPI GetProcAmpRange(DWORD prop, void *range) = 0;
    virtual HRESULT WINAPI GetProcAmpValues(DWORD flags, void *values) = 0;
    virtual HRESULT WINAPI SetProcAmpValues(DWORD flags, void *values) = 0;
    virtual HRESULT WINAPI GetFilteringRange(DWORD prop, void *range) = 0;
    virtual HRESULT WINAPI GetFilteringValue(DWORD prop, void *value) = 0;
    virtual HRESULT WINAPI SetFilteringValue(DWORD prop, void *value) = 0;
    virtual HRESULT WINAPI GetBackgroundColor(DWORD *color) = 0;
    virtual HRESULT WINAPI SetBackgroundColor(DWORD color) = 0;
};
struct IMFQualityAdvise_evr : tt::IUnknown {
    virtual HRESULT WINAPI SetDropMode(DWORD mode) = 0;
    virtual HRESULT WINAPI SetQualityLevel(DWORD level) = 0;
    virtual HRESULT WINAPI GetDropMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetQualityLevel(DWORD *level) = 0;
    virtual HRESULT WINAPI DropTime(LONGLONG interval) = 0;
};
struct IMFQualityAdviseLimits_evr : tt::IUnknown {
    virtual HRESULT WINAPI GetMaximumDropMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetMinimumQualityLevel(DWORD *level) = 0;
};
struct IQualProp_evr : tt::IUnknown {
    virtual HRESULT WINAPI get_FramesDroppedInRenderer(int *frames) = 0;
    virtual HRESULT WINAPI get_FramesDrawn(int *frames) = 0;
    virtual HRESULT WINAPI get_AvgFrameRate(int *fps) = 0;
    virtual HRESULT WINAPI get_Jitter(int *jitter) = 0;
    virtual HRESULT WINAPI get_AvgSyncOffset(int *offset) = 0;
    virtual HRESULT WINAPI get_DevSyncOffset(int *offset) = 0;
};
struct IDirect3DDeviceManager9_evr : tt::IUnknown {
    virtual HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT token) = 0;
    virtual HRESULT WINAPI OpenDeviceHandle(HANDLE *handle) = 0;
    virtual HRESULT WINAPI CloseDeviceHandle(HANDLE handle) = 0;
    virtual HRESULT WINAPI TestDevice(HANDLE handle) = 0;
    virtual HRESULT WINAPI LockDevice(HANDLE handle, void **device, BOOL block) = 0;
    virtual HRESULT WINAPI UnlockDevice(HANDLE handle, BOOL save_state) = 0;
    virtual HRESULT WINAPI GetVideoService(HANDLE handle, const GUID &riid, void **service) = 0;
};

struct D3DSURFACE_DESC_evr {
    DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality;
    UINT Width, Height;
};
struct D3DLOCKED_RECT_evr {
    INT Pitch;
    void *pBits;
};
struct IDirect3DSurface9_evr : tt::IUnknown {
    virtual HRESULT WINAPI GetDevice(void **dev) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &guid, const void *data, DWORD size, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &guid, void *data, DWORD *size) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID &guid) = 0;
    virtual DWORD WINAPI SetPriority(DWORD prio) = 0;
    virtual DWORD WINAPI GetPriority() = 0;
    virtual void WINAPI PreLoad() = 0;
    virtual DWORD WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetContainer(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetDesc(D3DSURFACE_DESC_evr *desc) = 0;
    virtual HRESULT WINAPI LockRect(D3DLOCKED_RECT_evr *rect, const RECT *r, DWORD flags) = 0;
    virtual HRESULT WINAPI UnlockRect() = 0;
    virtual HRESULT WINAPI GetDC(HDC *hdc) = 0;
    virtual HRESULT WINAPI ReleaseDC(HDC hdc) = 0;
};
struct IDirect3DDevice9_evr : tt::IUnknown {
    virtual HRESULT WINAPI TestCooperativeLevel() = 0;
    virtual UINT WINAPI GetAvailableTextureMem() = 0;
    virtual HRESULT WINAPI EvictManagedResources() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **d) = 0;
    virtual HRESULT WINAPI GetDeviceCaps(void *c) = 0;
    virtual HRESULT WINAPI GetDisplayMode(UINT sc, void *m) = 0;
    virtual HRESULT WINAPI GetCreationParameters(void *p) = 0;
    virtual HRESULT WINAPI SetCursorProperties(UINT x, UINT y, void *s) = 0;
    virtual void WINAPI SetCursorPosition(int x, int y, DWORD f) = 0;
    virtual BOOL WINAPI ShowCursor(BOOL s) = 0;
    virtual HRESULT WINAPI CreateAdditionalSwapChain(void *pp, void **sc) = 0;
    virtual HRESULT WINAPI GetSwapChain(UINT i, void **sc) = 0;
    virtual UINT WINAPI GetNumberOfSwapChains() = 0;
    virtual HRESULT WINAPI Reset(void *pp) = 0;
    virtual HRESULT WINAPI Present(const RECT *s, const RECT *d, HWND w, const void *r) = 0;
    virtual HRESULT WINAPI GetBackBuffer(UINT sc, UINT i, UINT t, IDirect3DSurface9_evr **b) = 0;
    virtual HRESULT WINAPI GetRasterStatus(UINT sc, void *s) = 0;
    virtual HRESULT WINAPI SetDialogBoxMode(BOOL e) = 0;
    virtual void WINAPI SetGammaRamp(UINT sc, DWORD f, const void *r) = 0;
    virtual void WINAPI GetGammaRamp(UINT sc, void *r) = 0;
    virtual HRESULT WINAPI CreateTexture(UINT w, UINT h, UINT levels, DWORD usage, DWORD fmt, DWORD pool, void **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateVolumeTexture(UINT w, UINT h, UINT d, UINT levels, DWORD usage, DWORD fmt, DWORD pool, void **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateCubeTexture(UINT e, UINT levels, DWORD usage, DWORD fmt, DWORD pool, void **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateVertexBuffer(UINT n, DWORD usage, DWORD fvf, DWORD pool, void **b, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateIndexBuffer(UINT n, DWORD usage, DWORD fmt, DWORD pool, void **b, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateRenderTarget(UINT w, UINT h, DWORD fmt, DWORD ms, DWORD q, BOOL lockable, IDirect3DSurface9_evr **s, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateDepthStencilSurface(UINT w, UINT h, DWORD fmt, DWORD ms, DWORD q, BOOL discard, IDirect3DSurface9_evr **s, HANDLE *sh) = 0;
    virtual HRESULT WINAPI UpdateSurface(IDirect3DSurface9_evr *src, const RECT *sr, IDirect3DSurface9_evr *dst, const POINT *dp) = 0;
    virtual HRESULT WINAPI UpdateTexture(void *src, void *dst) = 0;
    virtual HRESULT WINAPI GetRenderTargetData(IDirect3DSurface9_evr *rt, IDirect3DSurface9_evr *dst) = 0;
    virtual HRESULT WINAPI GetFrontBufferData(UINT sc, IDirect3DSurface9_evr *dst) = 0;
    virtual HRESULT WINAPI StretchRect(IDirect3DSurface9_evr *src, const RECT *sr, IDirect3DSurface9_evr *dst, const RECT *dr, DWORD filter) = 0;
    virtual HRESULT WINAPI ColorFill(IDirect3DSurface9_evr *s, const RECT *r, DWORD c) = 0;
    virtual HRESULT WINAPI CreateOffscreenPlainSurface(UINT w, UINT h, DWORD fmt, DWORD pool, IDirect3DSurface9_evr **s, HANDLE *sh) = 0;
    virtual HRESULT WINAPI SetRenderTarget(DWORD idx, IDirect3DSurface9_evr *rt) = 0;
    virtual HRESULT WINAPI GetRenderTarget(DWORD idx, IDirect3DSurface9_evr **rt) = 0;
    virtual HRESULT WINAPI SetDepthStencilSurface(IDirect3DSurface9_evr *ds) = 0;
    virtual HRESULT WINAPI GetDepthStencilSurface(IDirect3DSurface9_evr **ds) = 0;
    virtual HRESULT WINAPI BeginScene() = 0;
    virtual HRESULT WINAPI EndScene() = 0;
    virtual HRESULT WINAPI Clear(DWORD n, const void *rects, DWORD flags, DWORD color, float z, DWORD stencil) = 0;
    virtual HRESULT WINAPI SetTransform(DWORD st, const void *m) = 0;
    virtual HRESULT WINAPI GetTransform(DWORD st, void *m) = 0;
    virtual HRESULT WINAPI MultiplyTransform(DWORD st, const void *m) = 0;
    virtual HRESULT WINAPI SetViewport(const void *vp) = 0;
    virtual HRESULT WINAPI GetViewport(void *vp) = 0;
    virtual HRESULT WINAPI SetMaterial(const void *mat) = 0;
    virtual HRESULT WINAPI GetMaterial(void *mat) = 0;
    virtual HRESULT WINAPI SetLight(DWORD idx, const void *l) = 0;
    virtual HRESULT WINAPI GetLight(DWORD idx, void *l) = 0;
    virtual HRESULT WINAPI LightEnable(DWORD idx, BOOL en) = 0;
    virtual HRESULT WINAPI GetLightEnable(DWORD idx, BOOL *en) = 0;
    virtual HRESULT WINAPI SetClipPlane(DWORD idx, const float *p) = 0;
    virtual HRESULT WINAPI GetClipPlane(DWORD idx, float *p) = 0;
    virtual HRESULT WINAPI SetRenderState(DWORD st, DWORD val) = 0;
    virtual HRESULT WINAPI GetRenderState(DWORD st, DWORD *val) = 0;
    virtual HRESULT WINAPI CreateStateBlock(DWORD type, void **sb) = 0;
    virtual HRESULT WINAPI BeginStateBlock() = 0;
    virtual HRESULT WINAPI EndStateBlock(void **sb) = 0;
    virtual HRESULT WINAPI SetClipStatus(const void *cs) = 0;
    virtual HRESULT WINAPI GetClipStatus(void *cs) = 0;
    virtual HRESULT WINAPI GetTexture(DWORD stage, void **t) = 0;
    virtual HRESULT WINAPI SetTexture(DWORD stage, void *t) = 0;
    virtual HRESULT WINAPI GetTextureStageState(DWORD stage, DWORD type, DWORD *val) = 0;
    virtual HRESULT WINAPI SetTextureStageState(DWORD stage, DWORD type, DWORD val) = 0;
    virtual HRESULT WINAPI GetSamplerState(DWORD sampler, DWORD type, DWORD *val) = 0;
    virtual HRESULT WINAPI SetSamplerState(DWORD sampler, DWORD type, DWORD val) = 0;
    virtual HRESULT WINAPI ValidateDevice(DWORD *passes) = 0;
    virtual HRESULT WINAPI SetPaletteEntries(UINT idx, const void *entries) = 0;
    virtual HRESULT WINAPI GetPaletteEntries(UINT idx, void *entries) = 0;
    virtual HRESULT WINAPI SetCurrentTexturePalette(UINT idx) = 0;
    virtual HRESULT WINAPI GetCurrentTexturePalette(UINT *idx) = 0;
    virtual HRESULT WINAPI SetScissorRect(const RECT *r) = 0;
    virtual HRESULT WINAPI GetScissorRect(RECT *r) = 0;
    virtual HRESULT WINAPI SetSoftwareVertexProcessing(BOOL sw) = 0;
    virtual BOOL WINAPI GetSoftwareVertexProcessing() = 0;
    virtual HRESULT WINAPI SetNPatchMode(float segs) = 0;
    virtual float WINAPI GetNPatchMode() = 0;
    virtual HRESULT WINAPI DrawPrimitive(DWORD pt, UINT sv, UINT pc) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitive(DWORD pt, INT bvi, UINT mvi, UINT nv, UINT si, UINT pc) = 0;
    virtual HRESULT WINAPI DrawPrimitiveUP(DWORD pt, UINT pc, const void *data, UINT stride) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitiveUP(DWORD pt, UINT mvi, UINT nv, UINT pc, const void *idx, DWORD ifmt, const void *data, UINT stride) = 0;
    virtual HRESULT WINAPI ProcessVertices(UINT ssi, UINT di, UINT vc, void *dst, void *decl, DWORD flags) = 0;
    virtual HRESULT WINAPI CreateVertexDeclaration(const void *elems, void **decl) = 0;
    virtual HRESULT WINAPI SetVertexDeclaration(void *decl) = 0;
    virtual HRESULT WINAPI GetVertexDeclaration(void **decl) = 0;
    virtual HRESULT WINAPI SetFVF(DWORD fvf) = 0;
    virtual HRESULT WINAPI GetFVF(DWORD *fvf) = 0;
    virtual HRESULT WINAPI CreateVertexShader(const DWORD *bc, void **vs) = 0;
    virtual HRESULT WINAPI SetVertexShader(void *vs) = 0;
    virtual HRESULT WINAPI GetVertexShader(void **vs) = 0;
    virtual HRESULT WINAPI SetVertexShaderConstantF(UINT reg, const float *d, UINT n) = 0;
    virtual HRESULT WINAPI GetVertexShaderConstantF(UINT reg, float *d, UINT n) = 0;
    virtual HRESULT WINAPI SetVertexShaderConstantI(UINT reg, const int *d, UINT n) = 0;
    virtual HRESULT WINAPI GetVertexShaderConstantI(UINT reg, int *d, UINT n) = 0;
    virtual HRESULT WINAPI SetVertexShaderConstantB(UINT reg, const BOOL *d, UINT n) = 0;
    virtual HRESULT WINAPI GetVertexShaderConstantB(UINT reg, BOOL *d, UINT n) = 0;
    virtual HRESULT WINAPI SetStreamSource(UINT n, void *vb, UINT off, UINT stride) = 0;
    virtual HRESULT WINAPI GetStreamSource(UINT n, void **vb, UINT *off, UINT *stride) = 0;
    virtual HRESULT WINAPI SetStreamSourceFreq(UINT n, UINT div) = 0;
    virtual HRESULT WINAPI GetStreamSourceFreq(UINT n, UINT *div) = 0;
    virtual HRESULT WINAPI SetIndices(void *ib) = 0;
    virtual HRESULT WINAPI GetIndices(void **ib) = 0;
    virtual HRESULT WINAPI CreatePixelShader(const DWORD *bc, void **ps) = 0;
    virtual HRESULT WINAPI SetPixelShader(void *ps) = 0;
    virtual HRESULT WINAPI GetPixelShader(void **ps) = 0;
    virtual HRESULT WINAPI SetPixelShaderConstantF(UINT reg, const float *d, UINT n) = 0;
    virtual HRESULT WINAPI GetPixelShaderConstantF(UINT reg, float *d, UINT n) = 0;
    virtual HRESULT WINAPI SetPixelShaderConstantI(UINT reg, const int *d, UINT n) = 0;
    virtual HRESULT WINAPI GetPixelShaderConstantI(UINT reg, int *d, UINT n) = 0;
    virtual HRESULT WINAPI SetPixelShaderConstantB(UINT reg, const BOOL *d, UINT n) = 0;
    virtual HRESULT WINAPI GetPixelShaderConstantB(UINT reg, BOOL *d, UINT n) = 0;
    virtual HRESULT WINAPI DrawRectPatch(UINT h, const float *segs, const void *info) = 0;
    virtual HRESULT WINAPI DrawTriPatch(UINT h, const float *segs, const void *info) = 0;
    virtual HRESULT WINAPI DeletePatch(UINT h) = 0;
    virtual HRESULT WINAPI CreateQuery(DWORD type, void **q) = 0;
};
struct IMFDesiredSample_evr : tt::IUnknown {
    virtual HRESULT WINAPI GetDesiredSampleTimeAndDuration(LONGLONG *time, LONGLONG *duration) = 0;
    virtual void WINAPI SetDesiredSampleTimeAndDuration(LONGLONG time, LONGLONG duration) = 0;
    virtual void WINAPI Clear() = 0;
};

namespace {
TT_GUID(IID_IDirect3DDevice9_evr, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
TT_GUID(IID_IDirect3DResource9_evr, 0x05eec05d, 0x8f7d, 0x4362, 0xb9, 0x99, 0xd1, 0xba, 0xf3, 0x57, 0xc7, 0x04);
TT_GUID(IID_IMFDesiredSample_evr, 0x56c294d0, 0x753e, 0x4260, 0x8d, 0x61, 0xa3, 0xd8, 0x82, 0x0b, 0x1d, 0x54);
TT_GUID(MF_SA_REQUIRED_SAMPLE_COUNT_evr, 0x18802c61, 0x324b, 0x4952, 0xab, 0xd0, 0x17, 0x6f, 0xf5, 0xc6, 0x96, 0xff);
TT_GUID(IID_IDirect3DDevice9Ex_evr, 0xb18b10ce, 0x2649, 0x405a, 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a);
TT_GUID(IID_IDirect3DDeviceManager9_evr, 0xa0cade0f, 0x06d5, 0x4cf4, 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75);
TT_GUID(IID_IMediaEventSink_evr, 0x56a868a2, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IQualProp_evr, 0x1bd0ecb0, 0xf8e2, 0x11ce, 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3);
TT_GUID(IID_IMFQualityAdviseLimits_evr, 0xdfcd8e4d, 0x30b5, 0x4567, 0xac, 0xaa, 0x8e, 0xb5, 0xb7, 0x85, 0x3d, 0xc9);
TT_GUID(IID_IMFVideoDeviceID_, 0xa38d9567, 0x5a9c, 0x4f3c, 0xb2, 0x93, 0x8e, 0xb4, 0x15, 0xb2, 0x79, 0xba);
TT_GUID(IID_IMFVideoPresenter_, 0x29aff080, 0x182a, 0x4a5d, 0xaf, 0x3b, 0x44, 0x8f, 0x3a, 0x63, 0x46, 0xcb);
TT_GUID(IID_IMFVideoMixerControl_, 0xa5c6c53f, 0xc202, 0x4aa5, 0x96, 0x95, 0x17, 0x5b, 0xa8, 0xc5, 0x08, 0xa5);
TT_GUID(IID_IMFVideoMixerControl2_, 0x8459616d, 0x966e, 0x4930, 0xb6, 0x58, 0x54, 0xfa, 0x7e, 0x5a, 0x16, 0xd3);
TT_GUID(IID_IMFVideoPositionMapper_, 0x1f6a9f17, 0xe70b, 0x4e24, 0x8a, 0xe4, 0x0b, 0x2c, 0x3b, 0xa7, 0xa4, 0xae);
TT_GUID(IID_IMFVideoMixerBitmap_, 0x814c7b20, 0x0fdb, 0x4eec, 0xaf, 0x8f, 0xf9, 0x57, 0xc8, 0xf6, 0x9e, 0xdc);
TT_GUID(IID_IMFVideoProcessor_, 0x6ab0000c, 0xfece, 0x4d1f, 0xa2, 0xac, 0xa9, 0x57, 0x35, 0x30, 0x65, 0x6e);
TT_GUID(IID_IMFQualityAdvise_evr, 0xec15e2e9, 0xe36b, 0x4f7c, 0x87, 0x58, 0x77, 0xd4, 0x52, 0xef, 0x4c, 0xe7);
TT_GUID(VIDEO_ZOOM_RECT_, 0x7aaa1638, 0x1b7f, 0x4c93, 0xbd, 0x89, 0x5b, 0x9c, 0x9f, 0xb6, 0xfc, 0xf0);
TT_GUID(IID_IMFTopologyServiceLookupClient_, 0xfa99388a, 0x4383, 0x415a, 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7);
TT_GUID(IID_IDirectXVideoMemoryConfiguration_evr, 0xb7f916dd, 0xdb3b, 0x49c1, 0x84, 0xd7, 0xe4, 0x5e, 0xf9, 0x9e, 0xc7, 0x26);
TT_GUID(MR_VIDEO_MIXER_SERVICE_, 0x073cd2fc, 0x6cf4, 0x40b7, 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8);
TT_GUID(MR_VIDEO_ACCELERATION_SERVICE_, 0xefef5175, 0x5c7d, 0x4ce2, 0xbb, 0xbd, 0x34, 0xff, 0x8b, 0xca, 0x65, 0x54);

constexpr DWORD EVR_MAX_INPUT_STREAMS = 16;

bool valid_evr_device_id(const GUID &id)
{
    return guid_eq(id, IID_IDirect3DDevice9_evr) || guid_eq(id, IID_IDirect3DDevice9Ex_evr) || guid_eq(id, GUID_NULL_);
}
inline __attribute__((always_inline)) bool valid_norm_rect(const MFVideoNormalizedRect_ *r)
{
    return r && r->left >= 0.0f && r->top >= 0.0f && r->right <= 1.0f && r->bottom <= 1.0f &&
           r->left <= r->right && r->top <= r->bottom;
}

/* ---- EVR Video Mixer (IMFTransform, IMFVideoDeviceID, IMFVideoMixerControl2, IMFVideoPositionMapper,
 *      IMFTopologyServiceLookupClient, IMFGetService, IDirectXVideoMemoryConfiguration) */

class EvrVideoMixer;

class MixerDeviceId final : public IMFVideoDeviceID_ {
    EvrVideoMixer *m_;
public:
    explicit MixerDeviceId(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetDeviceID(GUID *id) override
    {
        if (!id) return E_POINTER;
        *id = IID_IDirect3DDevice9_evr;
        return S_OK;
    }
};
class MixerControl final : public IMFVideoMixerControl2_ {
    EvrVideoMixer *m_;
public:
    explicit MixerControl(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetStreamZOrder(DWORD id, DWORD z) override;
    HRESULT WINAPI GetStreamZOrder(DWORD id, DWORD *z) override;
    HRESULT WINAPI SetStreamOutputRect(DWORD id, const MFVideoNormalizedRect_ *rc) override;
    HRESULT WINAPI GetStreamOutputRect(DWORD id, MFVideoNormalizedRect_ *rc) override;
    HRESULT WINAPI SetMixingPrefs(DWORD flags) override;
    HRESULT WINAPI GetMixingPrefs(DWORD *flags) override;
};
class MixerPosMapper final : public IMFVideoPositionMapper_ {
    EvrVideoMixer *m_;
public:
    explicit MixerPosMapper(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI MapOutputCoordinateToInputStream(float x_out, float y_out, DWORD out_idx, DWORD in_idx, float *x_in, float *y_in) override;
};
class MixerLookupClient final : public IMFTopologyServiceLookupClient_ {
    EvrVideoMixer *m_;
public:
    explicit MixerLookupClient(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI InitServicePointers(IMFTopologyServiceLookup_ *lookup) override;
    HRESULT WINAPI ReleaseServicePointers() override;
};
class MixerGetService final : public IMFGetService_ {
    EvrVideoMixer *m_;
public:
    explicit MixerGetService(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class MixerMemConfig final : public IDirectXVideoMemoryConfiguration_evr {
    EvrVideoMixer *m_;
public:
    explicit MixerMemConfig(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type) override;
    HRESULT WINAPI SetSurfaceType(DWORD type) override;
};
class MixerBitmap final : public IMFVideoMixerBitmap_ {
    EvrVideoMixer *m_;
public:
    explicit MixerBitmap(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetAlphaBitmap(const void *bitmap) override { return bitmap ? S_OK : E_POINTER; }
    HRESULT WINAPI ClearAlphaBitmap() override { return S_OK; }
    HRESULT WINAPI UpdateAlphaBitmapParameters(const void *params) override { return params ? S_OK : E_POINTER; }
    HRESULT WINAPI GetAlphaBitmapParameters(void *params) override { return params ? MF_E_NOT_INITIALIZED : E_POINTER; }
};
class MixerVideoProc final : public IMFVideoProcessor_ {
    EvrVideoMixer *m_;
public:
    explicit MixerVideoProc(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAvailableVideoProcessorModes(UINT *count, GUID **modes) override;
    HRESULT WINAPI GetVideoProcessorCaps(GUID *mode, void *caps) override;
    HRESULT WINAPI GetVideoProcessorMode(GUID *mode) override;
    HRESULT WINAPI SetVideoProcessorMode(GUID *mode) override;
    HRESULT WINAPI GetProcAmpRange(DWORD prop, void *range) override;
    HRESULT WINAPI GetProcAmpValues(DWORD flags, void *values) override;
    HRESULT WINAPI SetProcAmpValues(DWORD flags, void *values) override;
    HRESULT WINAPI GetFilteringRange(DWORD prop, void *range) override;
    HRESULT WINAPI GetFilteringValue(DWORD prop, void *value) override;
    HRESULT WINAPI SetFilteringValue(DWORD prop, void *value) override;
    HRESULT WINAPI GetBackgroundColor(DWORD *color) override;
    HRESULT WINAPI SetBackgroundColor(DWORD color) override;
};
class MixerQuality final : public IMFQualityAdvise_evr {
    EvrVideoMixer *m_;
    DWORD drop_mode_ = 0, quality_ = 0;
public:
    explicit MixerQuality(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetDropMode(DWORD mode) override { __atomic_store_n(&drop_mode_, mode, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI SetQualityLevel(DWORD level) override { __atomic_store_n(&quality_, level, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI GetDropMode(DWORD *mode) override { if (!mode) return E_POINTER; *mode = __atomic_load_n(&drop_mode_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI GetQualityLevel(DWORD *level) override { if (!level) return E_POINTER; *level = __atomic_load_n(&quality_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI DropTime(LONGLONG) override { return (HRESULT)0xC00DA02A /* MF_E_DROPTIME_NOT_SUPPORTED */; }
};
class MixerClockSink final : public IMFClockStateSink_ {
    EvrVideoMixer *m_;
public:
    explicit MixerClockSink(EvrVideoMixer *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI OnClockStart(LONGLONG, LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockStop(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockPause(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockRestart(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockSetRate(LONGLONG, float) override { return S_OK; }
};
class MixerAttrs final : public Attributes<MixerAttrs, IMFAttributes_> {
    EvrVideoMixer *m_;
public:
    explicit MixerAttrs(EvrVideoMixer *m) : m_(m) { SetUINT32(MF_SA_D3D_AWARE, 1); }
    void drain_for_destroy() { drain_attributes(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
};

template <class T> using EvrComBox = tt::ComBoxNode<T>;

class EvrVideoMixer final : public IMFTransform_ {
    struct InnerUnk final : tt::IUnknown {
        EvrVideoMixer *self_;
        explicit InnerUnk(EvrVideoMixer *s) : self_(s) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI TT_NOSP AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI TT_NOSP Release() override { return self_->inner_release(); }
    };
    LONG own_refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
public:
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *inner_unknown() { return &inner_; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EvrVideoMixer *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        for (auto &s : self->inputs_) {
            if (auto *t = s.type) { s.type = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); t->unpin(); }
            if (auto *a = s.attrs) { s.attrs = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); a->unpin(); }
            if (auto *sm = s.sample) { s.sample = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(sm); }
        }
        if (auto *ot = self->out_type_) { self->out_type_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); ot->unpin(); }
        if (auto *oa = self->out_attrs_) { self->out_attrs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(oa); }
        if (auto *a = self->attrs_) { self->attrs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(a); }
        if (auto *dm = self->d3d_manager_) { self->d3d_manager_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); dm->unpin(); }
        self->qi_attrs_.drain_for_destroy();
        retry.end();
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(EvrVideoMixer *self) { destroy(self); }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return inner_qi(g, out);
    }
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return agg_addref_outer_ms(o);
        return inner_addref();
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return agg_release_outer_ms(o);
        return inner_release();
    }
    struct InputStream {
        DWORD id = 0;
        DWORD zorder = 0;
        MFVideoNormalizedRect_ out_rect = { 0.0f, 0.0f, 1.0f, 1.0f };
        EvrComBox<IMFMediaType_> *type = nullptr;
        EvrComBox<IMFAttributes_> *attrs = nullptr;
        IMFSample_ *sample = nullptr;
        /* Snapshot of input attributes taken at SetInputType time for GetOutputAvailableType. */
        ULONGLONG snap_fs = 0, snap_fps = 0, snap_par = ((ULONGLONG)1 << 32) | 1;
        MFVideoArea_ snap_ga = {};
        bool snap_has_ga = false;
        MFVideoArea_ snap_ps = {};
        bool snap_has_ps = false;
        bool snap_ps_enabled = false;
        GUID snap_sub = {};
    };

    MfLock lock_;
    MixerDeviceId dev_id_{ this };
    MixerControl control_{ this };
    MixerPosMapper pos_mapper_{ this };
    MixerLookupClient lookup_client_{ this };
    MixerGetService get_service_{ this };
    MixerMemConfig mem_config_{ this };
    MixerBitmap bitmap_{ this };
    MixerVideoProc video_proc_{ this };
    MixerQuality quality_{ this };
    MixerClockSink clock_sink_{ this };
    MixerAttrs qi_attrs_{ this };
    IMFAttributes_ *attrs_ = nullptr;
    IMFAttributes_ *out_attrs_ = nullptr;
    EvrComBox<IMFMediaType_> *out_type_ = nullptr;
    EvrComBox<tt::IUnknown> *d3d_manager_ = nullptr;
    struct DXVA2_Fixed32_ { uint16_t frac; int16_t val; };
    struct DXVA2_ValueRange_ { DXVA2_Fixed32_ min_val, max_val, def_val, step; };
    struct DXVA2_ProcAmpValues_ { DXVA2_Fixed32_ brightness, contrast, hue, saturation; };
    struct DXVA2_VideoProcessorCaps_ {
        UINT dev_caps, in_pool, fwd_refs, bwd_refs, reserved;
        UINT deint_tech, procamp_caps, vp_ops, noise_tech, detail_tech;
    };
    static constexpr GUID DXVA2_VideoProcSoftwareDevice_ = {
        0x4553d47f, 0xee7e, 0x4e3f, { 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10 }
    };

    DWORD mix_prefs_ = 0;
    DWORD bg_color_ = 0;
    DWORD surface_type_ = 1 /* DXVA2_SurfaceType_ProcessorRenderTarget */;
    LONGLONG out_lower_ = 0, out_upper_ = 0;
    GUID vp_mode_ = {};
    bool vp_mode_set_ = false;
    DXVA2_ProcAmpValues_ procamp_ = { { 0, 0 }, { 0, 1 }, { 0, 0 }, { 0, 1 } };
    DXVA2_Fixed32_ filters_[12] = {};
    std::vector<InputStream> inputs_;

    EvrVideoMixer()
    {
        tt_mf_create_attributes(&attrs_);
        if (attrs_) {
            MFVideoNormalizedRect_ z = { 0.0f, 0.0f, 1.0f, 1.0f };
            attrs_->SetBlob(VIDEO_ZOOM_RECT_, (const BYTE *)&z, sizeof(z));
        }
        tt_mf_create_attributes(&out_attrs_);
        InputStream s;
        s.id = 0; s.zorder = 0;
        IMFAttributes_ *a = nullptr;
        tt_mf_create_attributes(&a);
        if (a) {
            a->SetUINT32(MF_SA_REQUIRED_SAMPLE_COUNT_evr, 1);
            s.attrs = new (std::nothrow) EvrComBox<IMFAttributes_>(a);
            if (!s.attrs) a->Release();
        }
        if (tt::try_vec_grow(inputs_, 1)) {
            inputs_.push_back(s);
        } else if (s.attrs) {
            s.attrs->unpin();
        }
    }
    ~EvrVideoMixer() = default;
    __attribute__((always_inline)) InputStream *find_stream_locked(DWORD id)
    {
        for (auto &s : inputs_) if (s.id == id) return &s;
        return nullptr;
    }
    HRESULT WINAPI TT_NOSP inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        auto ret = [&](void *p) -> HRESULT {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
            AddRef();
            return tt_com_qi_publish_ref(out, p, static_cast<IMFTransform_ *>(this));
        };
        if (guid_eq(g, IID_IMFVideoDeviceID_)) return ret(&dev_id_);
        if (guid_eq(g, IID_IMFVideoMixerControl_) || guid_eq(g, IID_IMFVideoMixerControl2_)) return ret(&control_);
        if (guid_eq(g, IID_IMFVideoPositionMapper_)) return ret(&pos_mapper_);
        if (guid_eq(g, IID_IMFTopologyServiceLookupClient_)) return ret(&lookup_client_);
        if (guid_eq(g, IID_IMFGetService)) return ret(&get_service_);
        if (guid_eq(g, IID_IDirectXVideoMemoryConfiguration_evr)) return ret(&mem_config_);
        if (guid_eq(g, IID_IMFVideoMixerBitmap_)) return ret(&bitmap_);
        if (guid_eq(g, IID_IMFVideoProcessor_)) return ret(&video_proc_);
        if (guid_eq(g, IID_IMFQualityAdvise_evr)) return ret(&quality_);
        if (guid_eq(g, IID_IMFClockStateSink)) return ret(&clock_sink_);
        if (guid_eq(g, IID_IMFAttributes)) return ret(&qi_attrs_);
        if (guid_eq(g, IID_IMFTransform) || (!outer_ && guid_eq(g, IID_IUnknown)))
            return ret(static_cast<IMFTransform_ *>(this));
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) override
    {
        if (!in_min || !in_max || !out_min || !out_max) return E_POINTER;
        *in_min = 1; *in_max = EVR_MAX_INPUT_STREAMS;
        *out_min = 1; *out_max = 1;
        return S_OK;
    }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out) return E_POINTER;
        DWORD cnt;
        { MfGuard l(lock_); cnt = (DWORD)inputs_.size(); }
        *in = cnt;
        *out = 1;
        return S_OK;
    }
    HRESULT WINAPI GetStreamIDs(DWORD in_size, DWORD *in, DWORD out_size, DWORD *out) override
    {
        if (!in || !out) return E_POINTER;
        DWORD tmp[EVR_MAX_INPUT_STREAMS];
        size_t n = 0;
        {
            MfGuard l(lock_);
            if (in_size < inputs_.size() || out_size < 1) return MF_E_BUFFERTOOSMALL;
            n = inputs_.size();
            for (size_t i = 0; i < n; i++) tmp[i] = inputs_[i].id;
        }
        for (size_t i = 0; i < n; i++) in[i] = tmp[i];
        out[0] = 0;
        return S_OK;
    }
    HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
    {
        if (!info) return E_POINTER;
        {
            MfGuard l(lock_);
            if (!find_stream_locked(id)) return MF_E_INVALIDSTREAMNUMBER;
        }
        memset(info, 0, sizeof *info);
        info->dwFlags = 0x1 | 0x2 | 0x4;   /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | FIXED_SAMPLE_SIZE */
        if (id != 0) info->dwFlags |= 0x200 | 0x400;   /* MFT_INPUT_STREAM_REMOVABLE | MFT_INPUT_STREAM_OPTIONAL */
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
    {
        if (!info) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        memset(info, 0, sizeof *info);
        info->dwFlags = 0x1 | 0x2 | 0x4;   /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | FIXED_SAMPLE_SIZE */
        return S_OK;
    }
    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        if (!attrs_) return E_OUTOFMEMORY;
        return tt::com_publish(out, attrs_);
    }
    HRESULT WINAPI TT_NOSP GetInputStreamAttributes(DWORD id, IMFAttributes_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IMFAttributes_ *)nullptr)) return E_POINTER;
        EvrComBox<IMFAttributes_> *ab = nullptr;
        {
            MfGuard l(lock_);
            InputStream *s = find_stream_locked(id);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            ab = s->attrs;
            if (ab) ab->pin();
        }
        if (!ab) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        IMFAttributes_ *a = nullptr;
        {
            tt::ComBoxPin<IMFAttributes_> ab_pin(ab);
            a = ab->ptr;
            if (!tt::com_addref_safe(a)) return E_FAIL;
            refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
        }
        if (!tt_poke(out, a)) return E_POINTER;
        refs.give(a);
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteInputStream(DWORD id) override
    {
        if (id == 0) return MF_E_INVALIDSTREAMNUMBER;   /* reference stream 0 cannot be deleted */
        EvrComBox<IMFMediaType_> *drop_type = nullptr;
        EvrComBox<IMFAttributes_> *drop_attrs = nullptr;
        IMFSample_ *drop_sample = nullptr;
        {
            MfGuard l(lock_);
            size_t found = inputs_.size();
            for (size_t i = 0; i < inputs_.size(); i++) {
                if (inputs_[i].id == id) { found = i; break; }
            }
            if (found == inputs_.size()) return MF_E_INVALIDSTREAMNUMBER;
            DWORD removed_z = inputs_[found].zorder;
            drop_type = inputs_[found].type;
            drop_attrs = inputs_[found].attrs;
            drop_sample = inputs_[found].sample;
            size_t w = 0;
            for (size_t i = 0; i < inputs_.size(); i++) {
                if (i == found) continue;
                if (inputs_[i].zorder > removed_z) inputs_[i].zorder--;
                if (w != i) inputs_[w] = inputs_[i];
                w++;
            }
            inputs_.resize(w);
        }
        if (drop_type) drop_type->unpin();
        if (drop_attrs) drop_attrs->unpin();
        if (drop_sample && tt_probe_com_iface(drop_sample, 3, true)) { tt::AppCall app; drop_sample->Release(); }
        return S_OK;
    }
    HRESULT WINAPI AddInputStreams(DWORD n, DWORD *ids) override
    {
        if (!ids) return E_POINTER;
        if (!n || n > EVR_MAX_INPUT_STREAMS) return E_INVALIDARG;
        DWORD req[EVR_MAX_INPUT_STREAMS];
        if (!tt_peek_copy(req, ids, (size_t)n * sizeof(DWORD))) return E_POINTER;
        IMFAttributes_ *drop[EVR_MAX_INPUT_STREAMS];
        DWORD drop_n = 0;
        {
            MfGuard l(lock_);
            if (inputs_.size() > EVR_MAX_INPUT_STREAMS - n) return E_INVALIDARG;
            for (DWORD i = 0; i < n; i++) {
                if (find_stream_locked(req[i])) return E_INVALIDARG;
                for (DWORD j = 0; j < i; j++) if (req[j] == req[i]) return E_INVALIDARG;
            }
            if (!tt::try_vec_grow(inputs_, inputs_.size() + n)) return E_OUTOFMEMORY;
            for (DWORD i = 0; i < n; i++) {
                InputStream s;
                s.id = req[i];
                s.zorder = (DWORD)inputs_.size();
                IMFAttributes_ *a = nullptr;
                tt_mf_create_attributes(&a);
                if (a) {
                    s.attrs = new (std::nothrow) EvrComBox<IMFAttributes_>(a);
                    if (!s.attrs) drop[drop_n++] = a;
                }
                inputs_.push_back(s);
            }
        }
        for (DWORD i = 0; i < drop_n; i++) drop[i]->Release();
        return S_OK;
    }
    HRESULT WINAPI GetInputAvailableType(DWORD, DWORD, IMFMediaType_ **type) override
    {
        if (type && tt_mem_writable(type, sizeof(*type))) *type = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD idx, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        static const GUID *subs[] = { &MFVideoFormat_RGB32, &MFVideoFormat_ARGB32 };
        if (idx >= 2) return MF_E_NO_MORE_TYPES;
        ULONGLONG fs = 0, fps = 0, par = ((ULONGLONG)1 << 32) | 1;
        MFVideoArea_ ga{};
        bool has_ga = false;
        {
            MfGuard l(lock_);
            if (!inputs_[0].type) return MF_E_TRANSFORM_TYPE_NOT_SET;
            fs = inputs_[0].snap_fs;
            fps = inputs_[0].snap_fps;
            par = inputs_[0].snap_par;
            ga = inputs_[0].snap_ga;
            has_ga = inputs_[0].snap_has_ga;
            if (!has_ga && inputs_[0].snap_ps_enabled && inputs_[0].snap_has_ps) {
                ga = inputs_[0].snap_ps;
                has_ga = true;
            }
        }
        IMFMediaType_ *t = nullptr;
        HRESULT hr = tt_MFCreateVideoMediaTypeFromSubtype(subs[idx], &t);
        if (hr < 0) return hr;
        if (has_ga && ga.cx > 0 && ga.cy > 0) {
            ULONGLONG gfs = ((ULONGLONG)(UINT)ga.cx << 32) | (UINT)ga.cy;
            t->SetUINT64(MF_MT_FRAME_SIZE, gfs);
            t->SetBlob(MF_MT_GEOMETRIC_APERTURE, (const BYTE *)&ga, sizeof ga);
            t->SetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, (const BYTE *)&ga, sizeof ga);
        } else if (fs) {
            t->SetUINT64(MF_MT_FRAME_SIZE, fs);
        }
        if (fps) t->SetUINT64(MF_MT_FRAME_RATE, fps);
        t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, par);
        t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        t->SetUINT32(MF_MT_INTERLACE_MODE, INTERLACE_PROGRESSIVE);
        t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        *type = t;
        return S_OK;
    }
    static bool valid_video_type(IMFMediaType_ *t)
    {
        if (!tt_probe_com_iface(t, 33, true)) return false;
        GUID major = {}, sub = {};
        if (mf_get_guid(t, MF_MT_MAJOR_TYPE, &major) < 0 || !guid_eq(major, MFMediaType_Video)) return false;
        if (mf_get_guid(t, MF_MT_SUBTYPE, &sub) < 0) return false;
        return find_format(sub) != nullptr;
    }
    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (flags & ~1u) return E_INVALIDARG;
        if (!type && (flags & 1u)) return E_INVALIDARG;
        if (type && !tt_probe_com_iface(type, 33, true)) return E_POINTER;
        tt::CallRefs refs;
        inner_addref();
        refs.hold(this, [](void *p) { static_cast<EvrVideoMixer *>(p)->inner_release(); });
        EvrComBox<tt::IUnknown> *dm_box = nullptr;
        {
            MfGuard l(lock_);
            if (!find_stream_locked(id)) return MF_E_INVALIDSTREAMNUMBER;
            if (d3d_manager_) { dm_box = d3d_manager_; dm_box->pin(); }
        }
        if (dm_box) refs.hold(dm_box, [](void *q) { static_cast<EvrComBox<tt::IUnknown> *>(q)->unpin(); });
        if (type && !dm_box) return MF_E_NOT_INITIALIZED;
        if (type && dm_box) {
            IDirect3DDeviceManager9_evr *dm9 = nullptr;
            HRESULT qhr = E_NOINTERFACE;
            if (dm_box->ptr && tt_probe_com_iface(dm_box->ptr, 3, true)) {
                qhr = mf_qi(dm_box->ptr, IID_IDirect3DDeviceManager9_evr, (void **)&dm9);
                if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            }
            if (qhr >= 0 && dm9) {
                refs.hold(dm9, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
                HANDLE h = nullptr;
                HRESULT ohr = E_NOINTERFACE;
                if (tt_probe_com_iface(dm9, 10, true)) {
                    { tt::AppCall app; ohr = dm9->OpenDeviceHandle(&h); }
                    if (ohr >= 0 && h) { tt::AppCall app; dm9->CloseDeviceHandle(h); }
                }
                refs.undo(dm9);
                if (ohr < 0) return ohr;
            }
        }
        if (dm_box) refs.undo(dm_box);
        ULONGLONG fs = 0, fps = 0, par = ((ULONGLONG)1 << 32) | 1;
        MFVideoArea_ ga = {}, ps = {};
        bool has_ga = false, has_ps = false, ps_en = false;
        GUID sub = {};
        if (type) {
            if (!valid_video_type(type)) return MF_E_INVALIDMEDIATYPE;
            UINT indep = 0;
            HRESULT fhr = mf_get_u64(type, MF_MT_FRAME_SIZE, &fs);
            if (fhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (fhr < 0 || !(fs >> 32) || !(UINT)fs)
                return MF_E_INVALIDMEDIATYPE;
            HRESULT ihr = mf_get_u32(type, MF_MT_ALL_SAMPLES_INDEPENDENT, &indep);
            if (ihr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (ihr < 0 || !indep)
                return MF_E_INVALIDMEDIATYPE;
            if (mf_get_guid(type, MF_MT_SUBTYPE, &sub) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (mf_get_u64(type, MF_MT_FRAME_RATE, &fps) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            ULONGLONG tmp_par = 0;
            HRESULT par_hr = mf_get_u64(type, MF_MT_PIXEL_ASPECT_RATIO, &tmp_par);
            if (par_hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (par_hr >= 0 && (tmp_par >> 32) && (UINT)tmp_par) par = tmp_par;
            HRESULT ga_hr = mf_get_blob(type, MF_MT_GEOMETRIC_APERTURE, (BYTE *)&ga, sizeof ga);
            if (ga_hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (ga_hr >= 0 && ga.cx > 0 && ga.cy > 0) has_ga = true;
            HRESULT ps_hr = mf_get_blob(type, MF_MT_PAN_SCAN_APERTURE, (BYTE *)&ps, sizeof ps);
            if (ps_hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (ps_hr >= 0 && ps.cx > 0 && ps.cy > 0) has_ps = true;
            UINT pe = 0;
            HRESULT pe_hr = mf_get_u32(type, MF_MT_PAN_SCAN_ENABLED, &pe);
            if (pe_hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (pe_hr >= 0 && pe) ps_en = true;
        }
        if (flags & 1u) return S_OK;
        EvrComBox<IMFMediaType_> *next_box = nullptr;
        if (type) {
            { tt::AppCall app; type->AddRef(); }
            next_box = new (std::nothrow) EvrComBox<IMFMediaType_>(type);
            if (!next_box) { { tt::AppCall app; type->Release(); } return E_OUTOFMEMORY; }
        }
        EvrComBox<IMFMediaType_> *old = nullptr, *old_out = nullptr;
        HRESULT res = S_OK;
        {
            MfGuard l(lock_);
            InputStream *s = find_stream_locked(id);
            if (!s) { old = next_box; res = MF_E_INVALIDSTREAMNUMBER; }
            else {
                old = s->type;
                s->type = next_box;
                s->snap_fs = fs;
                s->snap_fps = fps;
                s->snap_par = par;
                s->snap_ga = ga;
                s->snap_has_ga = has_ga;
                s->snap_ps = ps;
                s->snap_has_ps = has_ps;
                s->snap_ps_enabled = ps_en;
                s->snap_sub = sub;
                if (id == 0 && !next_box) {
                    old_out = out_type_;
                    out_type_ = nullptr;
                }
            }
        }
        if (old) old->unpin();
        if (old_out) old_out->unpin();
        return res;
    }
    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (flags & ~1u) return E_INVALIDARG;
        if (!type && (flags & 1u)) return E_INVALIDARG;
        if (type && !tt_probe_com_iface(type, 33, true)) return E_POINTER;
        tt::CallRefs refs;
        inner_addref();
        refs.hold(this, [](void *p) { static_cast<EvrVideoMixer *>(p)->inner_release(); });
        bool has_dm = false, has_in0 = false;
        {
            MfGuard l(lock_);
            has_dm = (d3d_manager_ != nullptr);
            has_in0 = (!inputs_.empty() && inputs_[0].type != nullptr);
        }
        if (type) {
            if (!has_in0) return MF_E_INVALIDMEDIATYPE;
            if (!valid_video_type(type)) return MF_E_INVALIDMEDIATYPE;
            if (has_dm) {
                UINT indep = 0;
                HRESULT ihr = mf_get_u32(type, MF_MT_ALL_SAMPLES_INDEPENDENT, &indep);
                if (ihr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                if (ihr < 0 || !indep)
                    return MF_E_INVALIDMEDIATYPE;
            }
        }
        if (flags & 1u) return S_OK;
        EvrComBox<IMFMediaType_> *next_box = nullptr;
        if (type) {
            { tt::AppCall app; type->AddRef(); }
            next_box = new (std::nothrow) EvrComBox<IMFMediaType_>(type);
            if (!next_box) { { tt::AppCall app; type->Release(); } return E_OUTOFMEMORY; }
        }
        EvrComBox<IMFMediaType_> *old = nullptr;
        {
            MfGuard l(lock_);
            old = out_type_;
            out_type_ = next_box;
        }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = nullptr;
        tt::CallRefs refs;
        EvrComBox<IMFMediaType_> *tb = nullptr;
        {
            MfGuard l(lock_);
            InputStream *s = find_stream_locked(id);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (!s->type) return MF_E_TRANSFORM_TYPE_NOT_SET;
            tb = s->type;
            tb->pin();
        }
        refs.hold(tb, [](void *q) { static_cast<EvrComBox<IMFMediaType_> *>(q)->unpin(); });
        IMFMediaType_ *t = tb->ptr;
        if (!t || !tt::com_addref_safe(t)) return E_UNEXPECTED_;
        refs.hold(t, [](void *q) { tt::com_release_safe(static_cast<IMFMediaType_ *>(q)); });
        refs.undo(tb);
        if (!tt_poke(type, t)) return E_POINTER;
        refs.give(t);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = nullptr;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        EvrComBox<IMFMediaType_> *tb = nullptr;
        {
            MfGuard l(lock_);
            if (!out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            tb = out_type_;
            tb->pin();
        }
        refs.hold(tb, [](void *q) { static_cast<EvrComBox<IMFMediaType_> *>(q)->unpin(); });
        IMFMediaType_ *t = tb->ptr;
        if (!t || !tt::com_addref_safe(t)) return E_UNEXPECTED_;
        refs.hold(t, [](void *q) { tt::com_release_safe(static_cast<IMFMediaType_ *>(q)); });
        refs.undo(tb);
        if (!tt_poke(type, t)) return E_POINTER;
        refs.give(t);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetInputStatus(DWORD id, DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        DWORD fl = 0;
        {
            MfGuard l(lock_);
            if (inputs_.empty() || !inputs_[0].type || !out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            InputStream *s = find_stream_locked(id);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            fl = (s->type && !s->sample) ? 1u /* MFT_INPUT_STATUS_ACCEPT_DATA */ : 0u;
        }
        *flags = fl;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetOutputStatus(DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        DWORD fl = 0;
        {
            MfGuard l(lock_);
            if (inputs_.empty() || !inputs_[0].type || !out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            fl = inputs_[0].sample ? 1u /* MFT_OUTPUT_STATUS_SAMPLE_READY */ : 0u;
        }
        *flags = fl;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetOutputBounds(LONGLONG lower, LONGLONG upper) override
    {
        MfGuard l(lock_);
        out_lower_ = lower;
        out_upper_ = upper;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ProcessEvent(DWORD id, IMFMediaEvent_ *ev) override
    {
        if (!ev) return E_POINTER;
        MfGuard l(lock_);
        return find_stream_locked(id) ? S_OK : MF_E_INVALIDSTREAMNUMBER;
    }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) override
    {
        if (msg == 0 /* FLUSH */ || msg == 0x10000001u /* MFT_MESSAGE_NOTIFY_END_STREAMING */) {
            auto rel_s = [](void *q) { tt::com_release_safe(static_cast<IMFSample_ *>(q)); };
            tt::CallRefs refs;
            {
                MfGuard l(lock_);
                for (auto &s : inputs_) if (s.sample) { refs.hold(s.sample, rel_s); s.sample = nullptr; }
            }
            return S_OK;
        }
        if (msg == 2 /* SET_D3D_MANAGER */) {
            tt::IUnknown *next = (tt::IUnknown *)param;
            if (next && !tt_probe_com_iface(next, 3, true)) return E_INVALIDARG;
            tt::CallRefs refs;
            inner_addref();
            refs.hold(this, [](void *p) { static_cast<EvrVideoMixer *>(p)->inner_release(); });
            EvrComBox<tt::IUnknown> *next_box = nullptr;
            if (next) {
                { tt::AppCall app; next->AddRef(); }
                refs.hold(next, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
                next_box = new (std::nothrow) EvrComBox<tt::IUnknown>(next);
                if (!next_box) return E_OUTOFMEMORY;
                refs.give(next);
            }
            EvrComBox<tt::IUnknown> *old = nullptr;
            {
                MfGuard l(lock_);
                old = d3d_manager_;
                d3d_manager_ = next_box;
            }
            if (old) old->unpin();
            return S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) override
    {
        if (!sample || !tt_probe_com_iface(sample, 45, true)) return E_POINTER;
        if (flags) return E_INVALIDARG;
        tt::CallRefs refs;
        inner_addref();
        refs.hold(this, [](void *p) { static_cast<EvrVideoMixer *>(p)->inner_release(); });
        { tt::AppCall app; sample->AddRef(); }
        refs.hold(sample, [](void *q) { tt::com_release_safe(static_cast<IMFSample_ *>(q)); });
        HRESULT hr = S_OK;
        {
            MfGuard l(lock_);
            InputStream *s = find_stream_locked(id);
            if (!s) hr = MF_E_INVALIDSTREAMNUMBER;
            else if (!s->type || !out_type_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else if (s->sample) hr = MF_E_NOTACCEPTING;
            else { s->sample = sample; refs.give(sample); }
        }
        return hr;
    }
    static IDirect3DSurface9_evr *get_sample_surface(IMFSample_ *sample)
    {
        if (!sample || !tt_probe_com_iface(sample, 45, true)) return nullptr;
        DWORD cnt = 0;
        HRESULT hr;
        { tt::AppCall app; hr = sample->GetBufferCount(&cnt); }
        if (hr < 0 || !cnt) return nullptr;
        IMFMediaBuffer_ *buf = nullptr;
        { tt::AppCall app; hr = sample->GetBufferByIndex(0, &buf); }
        if (hr < 0 || !buf) return nullptr;
        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        tt::CallRefs refs;
        refs.hold(buf, rel_unk);
        IMFGetService_ *gs = nullptr;
        IDirect3DSurface9_evr *surf = nullptr;
        if (tt_probe_com_iface(buf, 3, true)) {
            hr = mf_qi(buf, IID_IMFGetService, (void **)&gs);
            if (hr >= 0 && gs) {
                refs.hold(gs, rel_unk);
                if (tt_probe_com_iface(gs, 4, true)) {
                    tt::StackGuid sg_svc(MR_BUFFER_SERVICE);
                    tt::StackGuid sg_iid(IID_IDirect3DSurface9);
                    if (sg_svc && sg_iid) {
                        tt::AppCall app;
                        hr = gs->GetService(sg_svc, sg_iid, (void **)&surf);
                    } else {
                        hr = E_OUTOFMEMORY;
                    }
                    if (hr < 0) surf = nullptr;
                    if (surf) {
                        refs.hold(surf, rel_unk);
                        if (!tt_probe_com_iface(surf, 17, true)) {
                            refs.undo(surf);
                            surf = nullptr;
                        }
                    }
                }
                refs.undo(gs);
            }
        }
        refs.undo(buf);
        if (surf) refs.give(surf);
        return surf;
    }
    static inline BYTE clamp_u8(int v) { return (BYTE)(v < 0 ? 0 : (v > 255 ? 255 : v)); }
    static void nv12_to_rgb32(BYTE *dst, UINT dst_stride, const BYTE *y_plane, UINT y_pitch,
                              const BYTE *uv_plane, UINT uv_pitch, UINT w, UINT h)
    {
        for (UINT y = 0; y < h; y++) {
            const BYTE *yr = y_plane + (size_t)y * y_pitch;
            const BYTE *uvr = uv_plane + (size_t)(y >> 1) * uv_pitch;
            BYTE *dr = dst + (size_t)y * dst_stride;
            for (UINT x = 0; x < w; x++) {
                int Y = (int)yr[x] - 16;
                int U = (int)uvr[(x & ~1u)] - 128;
                int V = (int)uvr[(x & ~1u) + 1] - 128;
                int c = 298 * Y;
                dr[x * 4 + 0] = clamp_u8((c + 516 * U + 128) >> 8);           /* B */
                dr[x * 4 + 1] = clamp_u8((c - 100 * U - 208 * V + 128) >> 8); /* G */
                dr[x * 4 + 2] = clamp_u8((c + 409 * V + 128) >> 8);           /* R */
                dr[x * 4 + 3] = 0xff;
            }
        }
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        if (!bufs || !status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        *status = 0;
        if (flags || n != 1) return E_INVALIDARG;
        if (!tt_mem_writable(bufs, sizeof(*bufs))) return E_POINTER;
        if (bufs[0].dwStreamID != 0) return MF_E_INVALIDSTREAMNUMBER;
        IMFSample_ *out_sample = bufs[0].pSample;
        if (!out_sample || !tt_probe_com_iface(out_sample, 45, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        inner_addref();
        refs.hold(this, [](void *p) { static_cast<EvrVideoMixer *>(p)->inner_release(); });
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        DWORD out_bufs = 0;
        HRESULT obhr;
        { tt::AppCall app; obhr = out_sample->GetBufferCount(&out_bufs); }
        if (obhr < 0 || out_bufs == 0) return E_INVALIDARG;
        IMFSample_ *in_sample = nullptr;
        ULONGLONG in_fs = 0;
        GUID in_sub = {};
        {
            MfGuard l(lock_);
            if (!out_type_ || inputs_.empty() || !inputs_[0].type) {
                l.unlock();
                /* Windows asks the sample for its Direct3D surface first. With the types set, a plain memory buffer is
                 * taken here all the same: EvrVideoPresenter draws from one. */
                IDirect3DSurface9_evr *osurf = get_sample_surface(out_sample);
                if (!osurf) return E_NOINTERFACE;
                hold_c(osurf);
                return MF_E_TRANSFORM_TYPE_NOT_SET;
            }
            in_fs = inputs_[0].snap_fs;
            in_sub = inputs_[0].snap_sub;
            if (!inputs_[0].sample) {
                l.unlock();
                /* If no input sample is queued yet, Windows EVR mixer fills output black when desired time is set. */
                IMFDesiredSample_evr *des = nullptr;
                bool has_desired = false;
                HRESULT qhr = mf_qi(out_sample, IID_IMFDesiredSample_evr, (void **)&des);
                if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                if (qhr >= 0 && des) {
                    hold_c(des);
                    if (tt_probe_com_iface(des, 6, true)) {
                        LONGLONG dt = 0, dd = 0;
                        HRESULT dhr;
                        { tt::AppCall app; dhr = des->GetDesiredSampleTimeAndDuration(&dt, &dd); }
                        if (dhr >= 0) has_desired = true;
                    }
                    refs.undo(des);
                }
                if (!has_desired) return MF_E_TRANSFORM_NEED_MORE_INPUT;
                IDirect3DSurface9_evr *osurf = get_sample_surface(out_sample);
                if (osurf) {
                    hold_c(osurf);
                    D3DSURFACE_DESC_evr desc = {};
                    D3DLOCKED_RECT_evr lr = {};
                    HRESULT ghr, lhr = E_FAIL;
                    { tt::AppCall app; ghr = osurf->GetDesc(&desc); }
                    if (ghr >= 0) { tt::AppCall app; lhr = osurf->LockRect(&lr, nullptr, 0); }
                    if (lhr >= 0) {
                        refs.hold(osurf, [](void *q) { tt::AppCall a; static_cast<IDirect3DSurface9_evr *>(q)->UnlockRect(); });
                        if (lr.pBits && lr.Pitch > 0 && desc.Width > 0 && desc.Height > 0) {
                            UINT bpp = (desc.Format == 21u || desc.Format == 22u) ? 4u : 1u;
                            size_t row_bytes = 0;
                            if (!tt::checked_mul<size_t>((size_t)desc.Width, bpp, &row_bytes) || row_bytes > (size_t)(UINT)lr.Pitch)
                                row_bytes = (size_t)(UINT)lr.Pitch;
                            size_t stride_span = 0, fill_bytes = 0;
                            if (tt::checked_mul<size_t>((size_t)(desc.Height - 1), (size_t)(UINT)lr.Pitch, &stride_span) &&
                                tt::checked_add<size_t>(stride_span, row_bytes, &fill_bytes) &&
                                tt_mem_writable(lr.pBits, fill_bytes)) {
                                for (UINT y = 0; y < desc.Height; y++)
                                    memset((BYTE *)lr.pBits + (size_t)y * (UINT)lr.Pitch, 0, row_bytes);
                            }
                        }
                        refs.undo(osurf);
                    }
                    refs.undo(osurf);
                }
                bufs[0].dwStatus = 0;
                bufs[0].pEvents = nullptr;
                return S_OK;
            }
            in_sample = inputs_[0].sample;
            inputs_[0].sample = nullptr;
        }
        hold_c(in_sample);
        LONGLONG ts = 0, dur = 0;
        {
            tt::AppCall app;
            if (in_sample->GetSampleTime(&ts) >= 0) out_sample->SetSampleTime(ts);
            if (in_sample->GetSampleDuration(&dur) >= 0) out_sample->SetSampleDuration(dur);
        }
        IMFMediaBuffer_ *dst_buf = nullptr;
        HRESULT bhr;
        { tt::AppCall app; bhr = out_sample->GetBufferByIndex(0, &dst_buf); }
        if (bhr >= 0 && dst_buf) {
            hold_c(dst_buf);
            IDirect3DSurface9_evr *isurf = get_sample_surface(in_sample);
            if (isurf) {
                hold_c(isurf);
                D3DSURFACE_DESC_evr idesc = {};
                D3DLOCKED_RECT_evr ilr = {};
                HRESULT ghr, lhr = E_FAIL;
                { tt::AppCall app; ghr = isurf->GetDesc(&idesc); }
                if (ghr >= 0) { tt::AppCall app; lhr = isurf->LockRect(&ilr, nullptr, 0); }
                if (lhr >= 0) {
                    refs.hold(isurf, [](void *q) { tt::AppCall a; static_cast<IDirect3DSurface9_evr *>(q)->UnlockRect(); });
                    if (ilr.pBits && ilr.Pitch > 0) {
                        UINT iw = idesc.Width ? idesc.Width : (UINT)(in_fs >> 32);
                        UINT ih = idesc.Height ? idesc.Height : (UINT)in_fs;
                        if (iw > 0 && ih > 0 && tt_probe_com_iface(dst_buf, 8, true)) {
                            BYTE *dp = nullptr;
                            DWORD dmax = 0;
                            HRESULT dlhr;
                            { tt::AppCall app; dlhr = dst_buf->Lock(&dp, &dmax, nullptr); }
                            if (dlhr >= 0) {
                                refs.hold(dst_buf, [](void *q) { tt::AppCall a; static_cast<IMFMediaBuffer_ *>(q)->Unlock(); });
                                if (dp) {
                                    size_t row4 = 0, need = 0;
                                    if (tt::checked_mul<size_t>((size_t)iw, 4u, &row4) &&
                                        tt::checked_mul<size_t>(row4, (size_t)ih, &need) &&
                                        need <= UINT32_MAX && dmax >= need && tt_mem_writable(dp, need)) {
                                        if (guid_eq(in_sub, MFVideoFormat_NV12) || idesc.Format == fcc('N','V','1','2')) {
                                            size_t uv_min = ((size_t)iw + 1u) & ~(size_t)1u;
                                            size_t pitch = (size_t)(UINT)ilr.Pitch;
                                            size_t y_bytes = 0, src_bytes = 0;
                                            if (pitch >= uv_min && row4 <= UINT32_MAX &&
                                                tt::checked_mul<size_t>(pitch, (size_t)ih, &y_bytes) &&
                                                tt::checked_mul<size_t>(pitch, (size_t)ih + (((size_t)ih + 1u) >> 1), &src_bytes) &&
                                                tt_mem_readable(ilr.pBits, src_bytes)) {
                                                const BYTE *yp = (const BYTE *)ilr.pBits;
                                                const BYTE *uvp = yp + y_bytes;
                                                nv12_to_rgb32(dp, (UINT)row4, yp, (UINT)pitch, uvp, (UINT)pitch, iw, ih);
                                                { tt::AppCall app; dst_buf->SetCurrentLength((DWORD)need); }
                                            }
                                        } else if ((size_t)(UINT)ilr.Pitch >= row4) {
                                            size_t pitch = (size_t)(UINT)ilr.Pitch;
                                            size_t row = row4;
                                            size_t stride_span = 0, src_bytes = 0;
                                            if (tt::checked_mul<size_t>((size_t)(ih - 1), pitch, &stride_span) &&
                                                tt::checked_add<size_t>(stride_span, row, &src_bytes) &&
                                                tt_mem_readable(ilr.pBits, src_bytes)) {
                                                bool cp_ok = true;
                                                for (UINT y = 0; y < ih; y++) {
                                                    if (!tt_poke_copy(dp + (size_t)y * row, (const BYTE *)ilr.pBits + (size_t)y * pitch, row)) { cp_ok = false; break; }
                                                }
                                                if (cp_ok) { tt::AppCall app; dst_buf->SetCurrentLength((DWORD)need); }
                                            }
                                        }
                                    }
                                }
                                refs.undo(dst_buf);
                            }
                        }
                    }
                    refs.undo(isurf);
                }
                refs.undo(isurf);
            } else {
                tt::AppCall app;
                in_sample->CopyToBuffer(dst_buf);
            }
            refs.undo(dst_buf);
        }
        refs.undo(in_sample);
        bufs[0].dwStatus = 0;
        bufs[0].pEvents = nullptr;
        return S_OK;
    }
};

static WINAPI TT_NOSP __attribute__((noinline)) HRESULT mixer_qi_ms(EvrVideoMixer *m, const GUID &iid, void **out)
{
    if (__builtin_expect(m->outer() != nullptr, 0))
        return tt_com_outer_qi(m->outer(), tt_refiid_ptr(iid), out);
    return m->inner_qi(iid, out);
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG mixer_addref_ms(EvrVideoMixer *m)
{
    if (__builtin_expect(!m->outer(), 1)) return m->inner_addref();
    return agg_addref_outer_ms(m->outer());
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG mixer_inner_release_ms(EvrVideoMixer *m)
{
    return m->inner_release();
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG mixer_release_ms(EvrVideoMixer *m)
{
    if (__builtin_expect(!m->outer(), 1)) return mixer_inner_release_ms(m);
    return agg_release_outer_ms(m->outer());
}

HRESULT WINAPI TT_NOSP MixerDeviceId::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerDeviceId::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerDeviceId::Release() { return mixer_release_ms(m_); }

HRESULT WINAPI TT_NOSP MixerControl::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerControl::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerControl::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI TT_NOSP MixerControl::SetStreamZOrder(DWORD id, DWORD z)
{
    MfGuard l(m_->lock_);
    if (z >= m_->inputs_.size()) return E_INVALIDARG;
    auto *s = m_->find_stream_locked(id);
    if (!s) return MF_E_INVALIDSTREAMNUMBER;
    if ((id == 0) != (z == 0)) return MF_E_INVALIDREQUEST;   /* the reference stream stays at the bottom */
    s->zorder = z;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerControl::GetStreamZOrder(DWORD id, DWORD *z)
{
    if (!z) return E_POINTER;
    DWORD zv = 0;
    {
        MfGuard l(m_->lock_);
        auto *s = m_->find_stream_locked(id);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        zv = s->zorder;
    }
    *z = zv;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerControl::SetStreamOutputRect(DWORD id, const MFVideoNormalizedRect_ *rc)
{
    if (!rc) return E_POINTER;
    MFVideoNormalizedRect_ loc = *rc;
    if (!valid_norm_rect(&loc)) return E_INVALIDARG;
    MfGuard l(m_->lock_);
    auto *s = m_->find_stream_locked(id);
    if (!s) return MF_E_INVALIDSTREAMNUMBER;
    s->out_rect = loc;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerControl::GetStreamOutputRect(DWORD id, MFVideoNormalizedRect_ *rc)
{
    if (!rc) return E_POINTER;
    MFVideoNormalizedRect_ loc = {};
    {
        MfGuard l(m_->lock_);
        auto *s = m_->find_stream_locked(id);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        loc = s->out_rect;
    }
    *rc = loc;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerControl::SetMixingPrefs(DWORD flags)
{
    if (flags & ~0x1Fu) return E_INVALIDARG;
    MfGuard l(m_->lock_);
    m_->mix_prefs_ = flags;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerControl::GetMixingPrefs(DWORD *flags)
{
    if (!flags) return E_POINTER;
    DWORD fl = 0;
    { MfGuard l(m_->lock_); fl = m_->mix_prefs_; }
    *flags = fl;
    return S_OK;
}

HRESULT WINAPI TT_NOSP MixerPosMapper::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerPosMapper::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerPosMapper::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI TT_NOSP MixerPosMapper::MapOutputCoordinateToInputStream(float x_out, float y_out, DWORD out_idx, DWORD in_idx, float *x_in, float *y_in)
{
    if (!x_in || !y_in) return E_POINTER;
    if (out_idx != 0) return MF_E_INVALIDSTREAMNUMBER;
    MFVideoNormalizedRect_ rc = {};
    {
        MfGuard l(m_->lock_);
        if (in_idx >= m_->inputs_.size()) return MF_E_INVALIDSTREAMNUMBER;
        if (!m_->out_type_ || !m_->inputs_[in_idx].type) return MF_E_TRANSFORM_TYPE_NOT_SET;
        rc = m_->inputs_[in_idx].out_rect;
    }
    float w = rc.right - rc.left, h = rc.bottom - rc.top;
    *x_in = w > 0.0f ? (x_out - rc.left) / w : 0.0f;
    *y_in = h > 0.0f ? (y_out - rc.top) / h : 0.0f;
    return S_OK;
}

HRESULT WINAPI TT_NOSP MixerLookupClient::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerLookupClient::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerLookupClient::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI MixerLookupClient::InitServicePointers(IMFTopologyServiceLookup_ *lookup)
{
    return lookup ? S_OK : E_POINTER;
}
HRESULT WINAPI MixerLookupClient::ReleaseServicePointers() { return S_OK; }

HRESULT WINAPI TT_NOSP MixerGetService::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerGetService::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerGetService::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI TT_NOSP MixerGetService::GetService(const GUID &service, const GUID &iid, void **out)
{
    GUID iid_g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &iid_g)) return E_POINTER;
    const GUID *psvc = tt_refiid_ptr(service);
    GUID svc_g{};
    if (!psvc || !tt_peek_copy(&svc_g, psvc, sizeof svc_g)) return E_INVALIDARG;
    if (guid_eq(svc_g, MR_VIDEO_MIXER_SERVICE_)) {
        if (guid_eq(iid_g, IID_IMFVideoMixerControl_) || guid_eq(iid_g, IID_IMFVideoMixerControl2_) ||
            guid_eq(iid_g, IID_IMFVideoPositionMapper_) || guid_eq(iid_g, IID_IMFVideoMixerBitmap_) ||
            guid_eq(iid_g, IID_IMFVideoProcessor_))
            return mixer_qi_ms(m_, iid_g, out);
        return E_NOINTERFACE;
    }
    if (guid_eq(svc_g, MR_VIDEO_ACCELERATION_SERVICE_)) {
        if (guid_eq(iid_g, IID_IDirectXVideoMemoryConfiguration_evr)) return mixer_qi_ms(m_, iid_g, out);
        return E_NOINTERFACE;
    }
    return MF_E_UNSUPPORTED_SERVICE;
}

HRESULT WINAPI TT_NOSP MixerMemConfig::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerMemConfig::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerMemConfig::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI MixerMemConfig::GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type)
{
    if (!type) return E_POINTER;
    if (idx == 0) { *type = 1 /* DXVA2_SurfaceType_ProcessorRenderTarget */; return S_OK; }
    if (idx == 1) { *type = 2 /* DXVA2_SurfaceType_D3DRenderTargetTexture */; return S_OK; }
    return MF_E_NO_MORE_TYPES;
}
HRESULT WINAPI TT_NOSP MixerMemConfig::SetSurfaceType(DWORD type)
{
    if (type > 2) return E_INVALIDARG;
    MfGuard l(m_->lock_);
    m_->surface_type_ = type;
    return S_OK;
}

HRESULT WINAPI TT_NOSP MixerBitmap::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerBitmap::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerBitmap::Release() { return mixer_release_ms(m_); }

HRESULT WINAPI TT_NOSP MixerVideoProc::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerVideoProc::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerVideoProc::Release() { return mixer_release_ms(m_); }
HRESULT WINAPI MixerVideoProc::GetAvailableVideoProcessorModes(UINT *count, GUID **modes)
{
    if (!count || !modes || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(modes, sizeof(*modes)))
        return E_POINTER;
    *count = 0; *modes = nullptr;
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    }
    GUID *arr = (GUID *)am_co_alloc(sizeof(GUID));
    if (!arr) return E_OUTOFMEMORY;
    *arr = EvrVideoMixer::DXVA2_VideoProcSoftwareDevice_;
    *count = 1;
    *modes = arr;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetVideoProcessorCaps(GUID *mode, void *caps)
{
    GUID loc = {};
    if (!mode || !caps || !tt_peek_copy(&loc, mode, sizeof loc) ||
        !mf_mem_writable_ms(caps, sizeof(EvrVideoMixer::DXVA2_VideoProcessorCaps_)))
        return E_POINTER;
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        if (!guid_eq(loc, EvrVideoMixer::DXVA2_VideoProcSoftwareDevice_) &&
            (!m_->vp_mode_set_ || !guid_eq(loc, m_->vp_mode_)))
            return E_INVALIDARG;
    }
    EvrVideoMixer::DXVA2_VideoProcessorCaps_ c = {};
    c.dev_caps = 4u;       /* DXVA2_VPDev_SoftwareDevice */
    c.in_pool = 2u;        /* D3DPOOL_SYSTEMMEM */
    c.procamp_caps = 0xFu; /* Brightness | Contrast | Hue | Saturation */
    c.vp_ops = 0x1Fu;      /* YUV2RGB | StretchX | StretchY | SubRects | PlanarAlpha */
    return tt_poke_copy(caps, &c, sizeof c) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetVideoProcessorMode(GUID *mode)
{
    if (!mode || !mf_mem_writable_ms(mode, sizeof(GUID))) return E_POINTER;
    GUID loc = {};
    bool is_set = false;
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        is_set = m_->vp_mode_set_;
        if (is_set) loc = m_->vp_mode_;
    }
    if (!tt_poke_copy(mode, &loc, sizeof loc)) return E_POINTER;
    return is_set ? S_OK : S_FALSE;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::SetVideoProcessorMode(GUID *mode)
{
    GUID loc = {};
    if (!mode || !tt_peek_copy(&loc, mode, sizeof loc)) return E_POINTER;
    MfGuard l(m_->lock_);
    if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    m_->vp_mode_ = loc;
    m_->vp_mode_set_ = true;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetProcAmpRange(DWORD prop, void *range)
{
    if (!range || !mf_mem_writable_ms(range, sizeof(EvrVideoMixer::DXVA2_ValueRange_))) return E_POINTER;
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    }
    EvrVideoMixer::DXVA2_ValueRange_ r = {};
    switch (prop) {
    case 1u: /* DXVA2_ProcAmp_Brightness */ r = { { 0, -100 }, { 0, 100 }, { 0, 0 }, { 6554, 0 } }; break;
    case 2u: /* DXVA2_ProcAmp_Contrast */   r = { { 0, 0 },    { 0, 10 },  { 0, 1 }, { 655, 0 } };  break;
    case 4u: /* DXVA2_ProcAmp_Hue */        r = { { 0, -180 }, { 0, 180 }, { 0, 0 }, { 6554, 0 } }; break;
    case 8u: /* DXVA2_ProcAmp_Saturation */ r = { { 0, 0 },    { 0, 10 },  { 0, 1 }, { 655, 0 } };  break;
    default: return E_INVALIDARG;
    }
    return tt_poke_copy(range, &r, sizeof r) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetProcAmpValues(DWORD flags, void *values)
{
    if (!values || !mf_mem_writable_ms(values, sizeof(EvrVideoMixer::DXVA2_ProcAmpValues_))) return E_POINTER;
    if (flags & ~0xFu) return E_INVALIDARG;
    EvrVideoMixer::DXVA2_ProcAmpValues_ cur = {};
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        cur = m_->procamp_;
    }
    EvrVideoMixer::DXVA2_ProcAmpValues_ out = {};
    if (!tt_peek_copy(&out, values, sizeof out)) return E_POINTER;
    if (flags & 1u) out.brightness = cur.brightness;
    if (flags & 2u) out.contrast = cur.contrast;
    if (flags & 4u) out.hue = cur.hue;
    if (flags & 8u) out.saturation = cur.saturation;
    return tt_poke_copy(values, &out, sizeof out) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::SetProcAmpValues(DWORD flags, void *values)
{
    EvrVideoMixer::DXVA2_ProcAmpValues_ in = {};
    if (!values || !tt_peek_copy(&in, values, sizeof in)) return E_POINTER;
    if (flags & ~0xFu) return E_INVALIDARG;
    MfGuard l(m_->lock_);
    if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    if (flags & 1u) m_->procamp_.brightness = in.brightness;
    if (flags & 2u) m_->procamp_.contrast = in.contrast;
    if (flags & 4u) m_->procamp_.hue = in.hue;
    if (flags & 8u) m_->procamp_.saturation = in.saturation;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetFilteringRange(DWORD prop, void *range)
{
    if (!range || !mf_mem_writable_ms(range, sizeof(EvrVideoMixer::DXVA2_ValueRange_))) return E_POINTER;
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    }
    if (prop < 1u || prop > 12u) return E_INVALIDARG;
    EvrVideoMixer::DXVA2_ValueRange_ r = { { 0, 0 }, { 0, 100 }, { 0, 0 }, { 0, 1 } };
    return tt_poke_copy(range, &r, sizeof r) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetFilteringValue(DWORD prop, void *value)
{
    if (!value || !mf_mem_writable_ms(value, sizeof(EvrVideoMixer::DXVA2_Fixed32_))) return E_POINTER;
    EvrVideoMixer::DXVA2_Fixed32_ v = {};
    {
        MfGuard l(m_->lock_);
        if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        if (prop < 1u || prop > 12u) return E_INVALIDARG;
        v = m_->filters_[prop - 1u];
    }
    return tt_poke_copy(value, &v, sizeof v) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::SetFilteringValue(DWORD prop, void *value)
{
    EvrVideoMixer::DXVA2_Fixed32_ v = {};
    if (!value || !tt_peek_copy(&v, value, sizeof v)) return E_POINTER;
    MfGuard l(m_->lock_);
    if (!m_->out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
    if (prop < 1u || prop > 12u) return E_INVALIDARG;
    m_->filters_[prop - 1u] = v;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::GetBackgroundColor(DWORD *color)
{
    if (!color) return E_POINTER;
    DWORD clr = 0;
    { MfGuard l(m_->lock_); clr = m_->bg_color_; }
    *color = clr;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MixerVideoProc::SetBackgroundColor(DWORD color)
{
    MfGuard l(m_->lock_);
    m_->bg_color_ = color;
    return S_OK;
}

HRESULT WINAPI TT_NOSP MixerQuality::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerQuality::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerQuality::Release() { return mixer_release_ms(m_); }

HRESULT WINAPI TT_NOSP MixerClockSink::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerClockSink::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerClockSink::Release() { return mixer_release_ms(m_); }

HRESULT WINAPI TT_NOSP MixerAttrs::QueryInterface(const GUID &iid, void **out) { return mixer_qi_ms(m_, iid, out); }
ULONG WINAPI TT_NOSP MixerAttrs::AddRef() { return mixer_addref_ms(m_); }
ULONG WINAPI TT_NOSP MixerAttrs::Release() { return mixer_release_ms(m_); }

/* ---- EVR Video Presenter (IMFVideoPresenter/IMFClockStateSink, IMFVideoDeviceID, IMFVideoDisplayControl,
 *      IMFTopologyServiceLookupClient, IMFGetService, IDirectXVideoMemoryConfiguration) */

class EvrVideoPresenter;

class PresenterDeviceId final : public IMFVideoDeviceID_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterDeviceId(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetDeviceID(GUID *id) override
    {
        if (!id) return E_POINTER;
        *id = IID_IDirect3DDevice9_evr;
        return S_OK;
    }
};
class PresenterDisplay final : public IMFVideoDisplayControl_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterDisplay(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetNativeVideoSize(SIZE *video, SIZE *ar) override;
    HRESULT WINAPI GetIdealVideoSize(SIZE *min, SIZE *max) override;
    HRESULT WINAPI SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst) override;
    HRESULT WINAPI GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst) override;
    HRESULT WINAPI SetAspectRatioMode(DWORD mode) override;
    HRESULT WINAPI GetAspectRatioMode(DWORD *mode) override;
    HRESULT WINAPI SetVideoWindow(HWND hwnd) override;
    HRESULT WINAPI GetVideoWindow(HWND *hwnd) override;
    HRESULT WINAPI RepaintVideo() override;
    HRESULT WINAPI GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time) override;
    HRESULT WINAPI SetBorderColor(DWORD color) override;
    HRESULT WINAPI GetBorderColor(DWORD *color) override;
    HRESULT WINAPI SetRenderingPrefs(DWORD flags) override;
    HRESULT WINAPI GetRenderingPrefs(DWORD *flags) override;
    HRESULT WINAPI SetFullscreen(BOOL full) override;
    HRESULT WINAPI GetFullscreen(BOOL *full) override;
};
class PresenterLookupClient final : public IMFTopologyServiceLookupClient_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterLookupClient(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI InitServicePointers(IMFTopologyServiceLookup_ *lookup) override;
    HRESULT WINAPI ReleaseServicePointers() override;
};
class PresenterGetService final : public IMFGetService_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterGetService(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class PresenterMemConfig final : public IDirectXVideoMemoryConfiguration_evr {
    EvrVideoPresenter *p_;
public:
    explicit PresenterMemConfig(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type) override;
    HRESULT WINAPI SetSurfaceType(DWORD type) override;
};
class PresenterQualProp final : public IQualProp_evr {
    EvrVideoPresenter *p_;
public:
    explicit PresenterQualProp(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI get_FramesDroppedInRenderer(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_FramesDrawn(int *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_AvgFrameRate(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_Jitter(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_AvgSyncOffset(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_DevSyncOffset(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
};
class PresenterPosMapper final : public IMFVideoPositionMapper_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterPosMapper(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI MapOutputCoordinateToInputStream(float xo, float yo, DWORD, DWORD, float *xi, float *yi) override
    {
        if (!xi || !yi) return E_POINTER;
        *xi = xo; *yi = yo;
        return S_OK;
    }
};
class PresenterRateSupport final : public IMFRateSupport_ {
    EvrVideoPresenter *p_;
public:
    explicit PresenterRateSupport(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetSlowestRate(int dir, BOOL, float *rate) override
    {
        if (!rate) return E_POINTER;
        if (dir < 0 || dir > 1) return E_INVALIDARG;
        *rate = 0.0f;
        return S_OK;
    }
    HRESULT WINAPI GetFastestRate(int dir, BOOL, float *rate) override
    {
        if (!rate) return E_POINTER;
        if (dir < 0 || dir > 1) return E_INVALIDARG;
        *rate = (dir == 1) ? -1000.0f : 1000.0f;
        return S_OK;
    }
    HRESULT WINAPI IsRateSupported(BOOL, float rate, float *nearest) override
    {
        if (nearest) *nearest = rate;
        return S_OK;
    }
};
class PresenterQualityAdvise final : public IMFQualityAdvise_evr {
    EvrVideoPresenter *p_;
    DWORD drop_mode_ = 0, quality_level_ = 0;
public:
    explicit PresenterQualityAdvise(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetDropMode(DWORD mode) override
    {
        if (mode != 0) return (HRESULT)0xC00DA028; /* MF_E_NO_MORE_DROP_MODES */
        __atomic_store_n(&drop_mode_, mode, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI SetQualityLevel(DWORD level) override
    {
        if (level != 0) return (HRESULT)0xC00DA029; /* MF_E_NO_MORE_QUALITY_LEVELS */
        __atomic_store_n(&quality_level_, level, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI GetDropMode(DWORD *mode) override
    {
        if (!mode) return E_POINTER;
        *mode = __atomic_load_n(&drop_mode_, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI GetQualityLevel(DWORD *level) override
    {
        if (!level) return E_POINTER;
        *level = __atomic_load_n(&quality_level_, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI DropTime(LONGLONG) override { return (HRESULT)0xC00DA02A; /* MF_E_DROPTIME_NOT_SUPPORTED */ }
};
class PresenterQualityLimits final : public IMFQualityAdviseLimits_evr {
    EvrVideoPresenter *p_;
public:
    explicit PresenterQualityLimits(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMaximumDropMode(DWORD *mode) override { if (!mode) return E_POINTER; *mode = 0; return S_OK; }
    HRESULT WINAPI GetMinimumQualityLevel(DWORD *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }
};
class PresenterD3DManager final : public IDirect3DDeviceManager9_evr {
    EvrVideoPresenter *p_;
public:
    explicit PresenterD3DManager(EvrVideoPresenter *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT token) override;
    HRESULT WINAPI OpenDeviceHandle(HANDLE *handle) override;
    HRESULT WINAPI CloseDeviceHandle(HANDLE handle) override;
    HRESULT WINAPI TestDevice(HANDLE handle) override;
    HRESULT WINAPI LockDevice(HANDLE handle, void **device, BOOL block) override;
    HRESULT WINAPI UnlockDevice(HANDLE handle, BOOL save_state) override;
    HRESULT WINAPI GetVideoService(HANDLE handle, const GUID &riid, void **service) override;
};

class EvrSoftD3D9Device;
class EvrSoftD3D9Surface final : public IDirect3DSurface9_evr {
    LONG refs_ = 1;
    EvrSoftD3D9Device *dev_;
    D3DSURFACE_DESC_evr desc_;
    UINT pitch_;
    BYTE bpp_;
    BYTE *bits_;
public:
    EvrSoftD3D9Surface(EvrSoftD3D9Device *dev, const D3DSURFACE_DESC_evr &desc, UINT pitch, BYTE bpp, BYTE *bits);
    ~EvrSoftD3D9Surface();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (guid_eq(g, IID_IUnknown) || guid_eq(g, IID_IDirect3DResource9_evr) || guid_eq(g, IID_IDirect3DSurface9)) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirect3DSurface9_evr *>(this), static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP GetDevice(void **dev) override;
    HRESULT WINAPI TT_NOSP SetPrivateData(const GUID &, const void *, DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPrivateData(const GUID &, void *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP FreePrivateData(const GUID &) override { return E_NOTIMPL; }
    DWORD WINAPI TT_NOSP SetPriority(DWORD) override { return 0; }
    DWORD WINAPI TT_NOSP GetPriority() override { return 0; }
    void WINAPI TT_NOSP PreLoad() override {}
    DWORD WINAPI TT_NOSP GetType() override { return 1u /* D3DRTYPE_SURFACE */; }
    HRESULT WINAPI TT_NOSP GetContainer(const GUID &, void **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) (void)tt_poke(out, (void *)nullptr);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP GetDesc(D3DSURFACE_DESC_evr *desc) override
    {
        if (!desc || !tt_mem_writable(desc, sizeof(*desc))) return (HRESULT)0x8876086C;
        return tt_probe_poke_copy(desc, &desc_, sizeof(desc_)) ? S_OK : (HRESULT)0x8876086C;
    }
    HRESULT WINAPI TT_NOSP LockRect(D3DLOCKED_RECT_evr *rect, const RECT *r, DWORD) override
    {
        if (!rect || !tt_mem_writable(rect, sizeof(*rect))) return (HRESULT)0x8876086C;
        BYTE *p = bits_;
        if (r) {
            RECT loc{};
            if (!tt_probe_peek_copy(&loc, r, sizeof(loc))) return (HRESULT)0x8876086C;
            if (loc.left < 0 || loc.top < 0 || loc.left >= loc.right || loc.top >= loc.bottom ||
                (UINT)loc.right > desc_.Width || (UINT)loc.bottom > desc_.Height)
                return (HRESULT)0x8876086C;
            if (loc.left || loc.top) {
                DWORD fmt = desc_.Format;
                size_t xoff = (planar_420(fmt) || fmt == fcc('N','V','1','1') || fmt == fcc('I','M','C','1') || fmt == fcc('I','M','C','3'))
                    ? (size_t)loc.left
                    : (fmt == fcc('P','0','1','0') ? (size_t)((uint64_t)loc.left * 2u) : (size_t)(((uint64_t)loc.left * bpp_) / 8u));
                p = bits_ + (size_t)loc.top * pitch_ + xoff;
            }
        }
        D3DLOCKED_RECT_evr lr = { (INT)pitch_, p };
        return tt_probe_poke_copy(rect, &lr, sizeof(lr)) ? S_OK : (HRESULT)0x8876086C;
    }
    HRESULT WINAPI TT_NOSP UnlockRect() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetDC(HDC *hdc) override
    {
        if (hdc && tt_mem_writable(hdc, sizeof(*hdc))) (void)tt_poke(hdc, (HDC)nullptr);
        return E_NOTIMPL;
    }
    HRESULT WINAPI TT_NOSP ReleaseDC(HDC) override { return E_NOTIMPL; }
};

/* Software D3D9 device fallback used only when d3d9.dll is unavailable or cannot create a Vulkan device,
 * matching Windows where EVR's default presenter always initializes its IDirect3DDeviceManager9. */
class EvrSoftD3D9Device final : public IDirect3DDevice9_evr {
    LONG refs_ = 1;
    HRESULT create_surface(UINT w, UINT h, DWORD fmt, DWORD pool, DWORD usage, IDirect3DSurface9_evr **s, HANDLE *sh)
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return (HRESULT)0x8876086C;
        if (!tt_poke(s, (IDirect3DSurface9_evr *)nullptr)) return (HRESULT)0x8876086C;
        if (sh) {
            if (!tt_mem_writable(sh, sizeof(*sh)) || !tt_poke(sh, (HANDLE)nullptr)) return (HRESULT)0x8876086C;
        }
        if (!w || !h) return (HRESULT)0x8876086C;
        const VideoFormat *f = find_code(fmt);
        if (!f) return (HRESULT)0x8876086C;
        uint64_t row = stride_for64(f, w);
        uint64_t rows = (uint64_t)h;
        if (planar_420(fmt)) {
            uint64_t w2 = ((uint64_t)w + 1u) & ~1ull;
            if (row < w2) row = w2;
            rows = (uint64_t)h + (((uint64_t)h + 1u) >> 1);
        } else if (fmt == fcc('P','0','1','0')) {
            uint64_t w2 = (((uint64_t)w + 1u) & ~1ull) * 2u;
            if (row < w2) row = w2;
            rows = (uint64_t)h + (((uint64_t)h + 1u) >> 1);
        } else if (fmt == fcc('N','V','1','1')) {
            uint64_t w4 = ((uint64_t)w + 3u) & ~3ull;
            if (row < w4) row = w4;
            rows = (uint64_t)h + (((uint64_t)h + 1u) >> 1);
        } else if (fmt == fcc('I','M','C','1') || fmt == fcc('I','M','C','3')) {
            rows = (uint64_t)h * 2u;
        }
        if (!row || row > (uint64_t)INT32_MAX || rows > SIZE_MAX) return (HRESULT)0x8876086C;
        size_t total = 0;
        if (!tt::checked_mul<size_t>((size_t)row, (size_t)rows, &total) || !total) return E_OUTOFMEMORY;
        BYTE *bits = (BYTE *)tt_heap_alloc_ms(total, true);
        if (!bits) return E_OUTOFMEMORY;
        D3DSURFACE_DESC_evr desc = { fmt, 1u /* D3DRTYPE_SURFACE */, usage, pool, 0u, 0u, w, h };
        auto *surf = new (std::nothrow) EvrSoftD3D9Surface(this, desc, (UINT)row, f->bpp, bits);
        if (!surf) { tt_heap_free_ms(bits); return E_OUTOFMEMORY; }
        if (!tt_poke(s, static_cast<IDirect3DSurface9_evr *>(surf))) { surf->Release(); return (HRESULT)0x8876086C; }
        return S_OK;
    }
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (guid_eq(g, IID_IUnknown) || guid_eq(g, IID_IDirect3DDevice9_evr)) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirect3DDevice9_evr *>(this), static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP TestCooperativeLevel() override { return S_OK; }
    UINT WINAPI TT_NOSP GetAvailableTextureMem() override { return 256u * 1024u * 1024u; }
    HRESULT WINAPI TT_NOSP EvictManagedResources() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetDirect3D(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetDeviceCaps(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetDisplayMode(UINT, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetCreationParameters(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetCursorProperties(UINT, UINT, void *) override { return E_NOTIMPL; }
    void WINAPI TT_NOSP SetCursorPosition(int, int, DWORD) override {}
    BOOL WINAPI TT_NOSP ShowCursor(BOOL) override { return FALSE; }
    HRESULT WINAPI TT_NOSP CreateAdditionalSwapChain(void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetSwapChain(UINT, void **) override { return E_NOTIMPL; }
    UINT WINAPI TT_NOSP GetNumberOfSwapChains() override { return 1; }
    HRESULT WINAPI TT_NOSP Reset(void *) override { return S_OK; }
    HRESULT WINAPI TT_NOSP Present(const RECT *, const RECT *, HWND, const void *) override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetBackBuffer(UINT, UINT, UINT, IDirect3DSurface9_evr **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetRasterStatus(UINT, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetDialogBoxMode(BOOL) override { return S_OK; }
    void WINAPI TT_NOSP SetGammaRamp(UINT, DWORD, const void *) override {}
    void WINAPI TT_NOSP GetGammaRamp(UINT, void *) override {}
    HRESULT WINAPI TT_NOSP CreateTexture(UINT, UINT, UINT, DWORD, DWORD, DWORD, void **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateVolumeTexture(UINT, UINT, UINT, UINT, DWORD, DWORD, DWORD, void **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateCubeTexture(UINT, UINT, DWORD, DWORD, DWORD, void **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateVertexBuffer(UINT, DWORD, DWORD, DWORD, void **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateIndexBuffer(UINT, DWORD, DWORD, DWORD, void **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateRenderTarget(UINT w, UINT h, DWORD fmt, DWORD, DWORD, BOOL, IDirect3DSurface9_evr **s, HANDLE *sh) override
    {
        return create_surface(w, h, fmt, 0u /* D3DPOOL_DEFAULT */, 1u /* D3DUSAGE_RENDERTARGET */, s, sh);
    }
    HRESULT WINAPI TT_NOSP CreateDepthStencilSurface(UINT, UINT, DWORD, DWORD, DWORD, BOOL, IDirect3DSurface9_evr **, HANDLE *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP UpdateSurface(IDirect3DSurface9_evr *, const RECT *, IDirect3DSurface9_evr *, const POINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP UpdateTexture(void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetRenderTargetData(IDirect3DSurface9_evr *, IDirect3DSurface9_evr *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetFrontBufferData(UINT, IDirect3DSurface9_evr *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP StretchRect(IDirect3DSurface9_evr *, const RECT *, IDirect3DSurface9_evr *, const RECT *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP ColorFill(IDirect3DSurface9_evr *, const RECT *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateOffscreenPlainSurface(UINT w, UINT h, DWORD fmt, DWORD pool, IDirect3DSurface9_evr **s, HANDLE *sh) override
    {
        return create_surface(w, h, fmt, pool, 0u, s, sh);
    }
    HRESULT WINAPI TT_NOSP SetRenderTarget(DWORD, IDirect3DSurface9_evr *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetRenderTarget(DWORD, IDirect3DSurface9_evr **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetDepthStencilSurface(IDirect3DSurface9_evr *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetDepthStencilSurface(IDirect3DSurface9_evr **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP BeginScene() override { return S_OK; }
    HRESULT WINAPI TT_NOSP EndScene() override { return S_OK; }
    HRESULT WINAPI TT_NOSP Clear(DWORD, const void *, DWORD, DWORD, float, DWORD) override { return S_OK; }
    HRESULT WINAPI TT_NOSP SetTransform(DWORD, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetTransform(DWORD, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP MultiplyTransform(DWORD, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetViewport(const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetViewport(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetMaterial(const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetMaterial(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetLight(DWORD, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetLight(DWORD, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP LightEnable(DWORD, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetLightEnable(DWORD, BOOL *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetClipPlane(DWORD, const float *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetClipPlane(DWORD, float *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetRenderState(DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetRenderState(DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateStateBlock(DWORD, void **sb) override
    {
        if (sb && tt_mem_writable(sb, sizeof(*sb))) (void)tt_poke(sb, (void *)nullptr);
        return E_NOTIMPL;
    }
    HRESULT WINAPI TT_NOSP BeginStateBlock() override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP EndStateBlock(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetClipStatus(const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetClipStatus(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetTexture(DWORD, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetTexture(DWORD, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetTextureStageState(DWORD, DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetTextureStageState(DWORD, DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetSamplerState(DWORD, DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetSamplerState(DWORD, DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP ValidateDevice(DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetPaletteEntries(UINT, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPaletteEntries(UINT, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetCurrentTexturePalette(UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetCurrentTexturePalette(UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetScissorRect(const RECT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetScissorRect(RECT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetSoftwareVertexProcessing(BOOL) override { return E_NOTIMPL; }
    BOOL WINAPI TT_NOSP GetSoftwareVertexProcessing() override { return TRUE; }
    HRESULT WINAPI TT_NOSP SetNPatchMode(float) override { return E_NOTIMPL; }
    float WINAPI GetNPatchMode() override { return 0.0f; }
    HRESULT WINAPI TT_NOSP DrawPrimitive(DWORD, UINT, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DrawIndexedPrimitive(DWORD, INT, UINT, UINT, UINT, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DrawPrimitiveUP(DWORD, UINT, const void *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DrawIndexedPrimitiveUP(DWORD, UINT, UINT, UINT, const void *, DWORD, const void *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP ProcessVertices(UINT, UINT, UINT, void *, void *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateVertexDeclaration(const void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetVertexDeclaration(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetVertexDeclaration(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetFVF(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetFVF(DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateVertexShader(const DWORD *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetVertexShader(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetVertexShader(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetVertexShaderConstantF(UINT, const float *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetVertexShaderConstantF(UINT, float *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetVertexShaderConstantI(UINT, const int *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetVertexShaderConstantI(UINT, int *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetVertexShaderConstantB(UINT, const BOOL *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetVertexShaderConstantB(UINT, BOOL *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetStreamSource(UINT, void *, UINT, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetStreamSource(UINT, void **, UINT *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetStreamSourceFreq(UINT, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetStreamSourceFreq(UINT, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetIndices(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetIndices(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreatePixelShader(const DWORD *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetPixelShader(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPixelShader(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetPixelShaderConstantF(UINT, const float *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPixelShaderConstantF(UINT, float *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetPixelShaderConstantI(UINT, const int *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPixelShaderConstantI(UINT, int *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP SetPixelShaderConstantB(UINT, const BOOL *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetPixelShaderConstantB(UINT, BOOL *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DrawRectPatch(UINT, const float *, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DrawTriPatch(UINT, const float *, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP DeletePatch(UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP CreateQuery(DWORD, void **) override { return E_NOTIMPL; }
};

EvrSoftD3D9Surface::EvrSoftD3D9Surface(EvrSoftD3D9Device *dev, const D3DSURFACE_DESC_evr &desc, UINT pitch, BYTE bpp, BYTE *bits)
    : dev_(dev), desc_(desc), pitch_(pitch), bpp_(bpp), bits_(bits)
{
    dev_->AddRef();
}
EvrSoftD3D9Surface::~EvrSoftD3D9Surface()
{
    tt_heap_free_ms(bits_);
    dev_->Release();
}
HRESULT WINAPI TT_NOSP EvrSoftD3D9Surface::GetDevice(void **dev)
{
    if (!dev || !tt_mem_writable(dev, sizeof(*dev)) || !tt_poke(dev, (void *)nullptr)) return (HRESULT)0x8876086C;
    dev_->AddRef();
    if (!tt_poke(dev, static_cast<void *>(dev_))) { dev_->Release(); return (HRESULT)0x8876086C; }
    return S_OK;
}

class EvrVideoPresenter final : public IMFVideoPresenter_ {
    struct InnerUnk final : tt::IUnknown {
        EvrVideoPresenter *self_;
        explicit InnerUnk(EvrVideoPresenter *s) : self_(s) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI TT_NOSP AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI TT_NOSP Release() override { return self_->inner_release(); }
    };
    LONG own_refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
public:
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *inner_unknown() { return &inner_; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EvrVideoPresenter *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->inner_dm_ || self->d3d9_mod_ || self->media_type_ || self->mixer_ || self->clock_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *dm = self->inner_dm_) { self->inner_dm_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); dm->unpin(); }
            if (HMODULE mod = self->d3d9_mod_) {
                self->d3d9_mod_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                static void *fl_slot;
                auto pFreeLib = (BOOL (WINAPI *)(HMODULE))tt_cached_builtin(&fl_slot, "kernel32", "FreeLibrary");
                if (pFreeLib) { tt::AppCall app; pFreeLib(mod); }
            }
            if (auto *mt = self->media_type_) { self->media_type_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); mt->unpin(); }
            if (auto *mx = self->mixer_) { self->mixer_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); mx->unpin(); }
            if (auto *ck = self->clock_) { self->clock_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(ck); }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(EvrVideoPresenter *self) { destroy(self); }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return inner_qi(g, out);
    }
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return agg_addref_outer_ms(o);
        return inner_addref();
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return agg_release_outer_ms(o);
        return inner_release();
    }
    MfLock lock_;
    PresenterDeviceId dev_id_{ this };
    PresenterDisplay display_{ this };
    PresenterLookupClient lookup_client_{ this };
    PresenterGetService get_service_{ this };
    PresenterMemConfig mem_config_{ this };
    PresenterQualProp qual_prop_{ this };
    PresenterPosMapper pos_mapper_{ this };
    PresenterRateSupport rate_support_{ this };
    PresenterQualityAdvise quality_advise_{ this };
    PresenterQualityLimits quality_limits_{ this };
    PresenterD3DManager d3d_mgr_{ this };
    EvrComBox<IDirect3DDeviceManager9_evr> *inner_dm_ = nullptr;
    HMODULE d3d9_mod_ = nullptr;
    EvrComBox<IMFTransform_> *mixer_ = nullptr;
    IMFPresentationClock_ *clock_ = nullptr;
    EvrComBox<IMFFormatMediaType_> *media_type_ = nullptr;
    HWND hwnd_ = nullptr;
    MFVideoNormalizedRect_ src_ = { 0.0f, 0.0f, 1.0f, 1.0f };
    RECT dst_ = {};
    UINT w_ = 0, h_ = 0, par_n_ = 1, par_d_ = 1;
    UINT frame_w_ = 0, frame_h_ = 0;
    LONGLONG frame_ts_ = 0;
    std::unique_ptr<BYTE, decltype(&free)> frame_rgb32_{ nullptr, &free };
    size_t frame_rgb32_len_ = 0;
    DWORD ar_mode_ = 3 /* MFVideoARMode_PreservePicture | MFVideoARMode_PreservePixel */, border_ = 0, prefs_ = 0;
    DWORD surface_type_ = 1;
    DWORD clock_state_ = MFCLOCK_STATE_STOPPED;
    float rate_ = 1.0f;
    bool shutdown_ = false;

    void apply_dst_to_mixer_type(IMFTransform_ *m)
    {
        if (!m || !tt_probe_com_iface(m, 26, true)) return;
        RECT dst = {};
        { MfGuard l(lock_); dst = dst_; }
        LONG dw = dst.right - dst.left, dh = dst.bottom - dst.top;
        IMFMediaType_ *t = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = m->GetOutputAvailableType(0, 0, &t); }
        if (ghr >= 0 && t) {
            tt::CallRefs refs;
            refs.hold(t, [](void *q) { tt::com_release_safe(static_cast<IMFMediaType_ *>(q)); });
            if (tt_probe_com_iface(t, 33, true)) {
                ULONGLONG fs = 0, par = 0;
                mf_get_u64(t, MF_MT_FRAME_SIZE, &fs);
                mf_get_u64(t, MF_MT_PIXEL_ASPECT_RATIO, &par);
                if (dw > 0 && dh > 0) {
                    ULONGLONG dfs = ((ULONGLONG)(UINT)dw << 32) | (UINT)dh;
                    mf_set_u64(t, MF_MT_FRAME_SIZE, dfs);
                    MFVideoArea_ ga = {};
                    ga.cx = dw;
                    ga.cy = dh;
                    mf_set_blob_raw(t, MF_MT_GEOMETRIC_APERTURE, (const BYTE *)&ga, sizeof ga);
                }
                HRESULT shr;
                { tt::AppCall app; shr = m->SetOutputType(0, t, 0); }
                if (shr >= 0) {
                    IMFFormatMediaType_ *vt = nullptr;
                    HRESULT qhr = mf_qi(t, IID_IMFVideoMediaType, (void **)&vt);
                    if (qhr >= 0 && vt) {
                        EvrComBox<IMFFormatMediaType_> *next = new (std::nothrow) EvrComBox<IMFFormatMediaType_>(vt);
                        if (!next) {
                            tt::com_release_safe(vt);
                        } else {
                            EvrComBox<IMFFormatMediaType_> *old = nullptr;
                            {
                                MfGuard l(lock_);
                                old = media_type_;
                                media_type_ = next;
                                if (fs) { w_ = (UINT)(fs >> 32); h_ = (UINT)fs; }
                                if ((par >> 32) && (UINT)par) { par_n_ = (UINT)(par >> 32); par_d_ = (UINT)par; }
                            }
                            if (old) old->unpin();
                        }
                    }
                }
            }
        }
    }

    ~EvrVideoPresenter() = default;
    __attribute__((always_inline)) EvrComBox<IDirect3DDeviceManager9_evr> *ensure_dm()
    {
        {
            MfGuard l(lock_);
            if (__builtin_expect(inner_dm_ != nullptr, 1)) { inner_dm_->pin(); return inner_dm_; }
        }
        return ensure_dm_slow_ms(this);
    }
    static WINAPI __attribute__((noinline, cold)) EvrComBox<IDirect3DDeviceManager9_evr> *ensure_dm_slow_ms(EvrVideoPresenter *self)
    {
        return self->ensure_dm_slow();
    }
    EvrComBox<IDirect3DDeviceManager9_evr> *ensure_dm_slow()
    {
        typedef HRESULT (WINAPI *create_dm_t)(UINT *, void **);
        static void *dm_slot;
        auto create_dm = (create_dm_t)tt_cached_builtin(&dm_slot, "dxva2", "DXVA2CreateDirect3DDeviceManager9");
        if (!create_dm) return nullptr;
        UINT token = 0;
        IDirect3DDeviceManager9_evr *raw = nullptr;
        if (create_dm(&token, (void **)&raw) < 0 || !raw) return nullptr;
        tt::UnwindUndo mod_undo((void *)nullptr, [](void *p) TT_NOSP {
            if (p && !tt_unwind_ending) {
                static void *fls;
                auto fl = (BOOL (WINAPI *)(HMODULE))tt_cached_builtin(&fls, "kernel32", "FreeLibrary");
                if (fl) { tt::AppCall app; fl((HMODULE)p); }
            }
        });
        tt::UnwindUndo raw_undo(raw, [](void *p) { if (p && !tt_unwind_ending) ((IDirect3DDeviceManager9_evr *)p)->Release(); });
        /* Initialize default D3D9 device on the desktop window (matching Windows EVR default presenter) */
        typedef HMODULE (WINAPI *ll_t)(const char *);
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
        typedef HWND (WINAPI *gdw_t)(void);
        static void *ll_slot, *fl_slot, *gpa_slot, *gdw_slot;
        auto pLoadLib = (ll_t)tt_cached_builtin(&ll_slot, "kernel32", "LoadLibraryA");
        auto pFreeLib = (fl_t)tt_cached_builtin(&fl_slot, "kernel32", "FreeLibrary");
        auto pGetProc = (gpa_t)tt_cached_builtin(&gpa_slot, "kernel32", "GetProcAddress");
        auto pGetDesk = (gdw_t)tt_cached_builtin(&gdw_slot, "user32", "GetDesktopWindow");
        HMODULE d3d9_mod = nullptr;
        bool dm_ready = false;
        if (pLoadLib) { tt::AppCall app; d3d9_mod = pLoadLib("d3d9.dll"); }
        if (d3d9_mod) mod_undo.held((void *)d3d9_mod);
        typedef tt::IUnknown *(WINAPI *d3d9_create_t)(UINT);
        auto pD3D9 = (d3d9_mod && pGetProc) ? (d3d9_create_t)pGetProc(d3d9_mod, "Direct3DCreate9") : nullptr;
        if (pD3D9 && tt_code_callable((const void *)pD3D9)) {
            tt::IUnknown *d3d9 = nullptr;
            { tt::AppCall app; d3d9 = pD3D9(32 /* D3D_SDK_VERSION */); }
            if (d3d9 && tt_probe_com_iface(d3d9, 17, true)) {
                tt::UnwindUndo d3d9_undo(d3d9, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); });
                struct D3D9_PP_ {
                    UINT BackBufferWidth, BackBufferHeight, BackBufferFormat, BackBufferCount;
                    DWORD MultiSampleType, MultiSampleQuality, SwapEffect;
                    HWND hDeviceWindow;
                    BOOL Windowed, EnableAutoDepthStencil;
                    DWORD AutoDepthStencilFormat, Flags;
                    UINT FullScreen_RefreshRateInHz, PresentationInterval;
                } pp{};
                HWND desk = pGetDesk ? pGetDesk() : nullptr;
                pp.BackBufferWidth = 1;
                pp.BackBufferHeight = 1;
                pp.BackBufferCount = 1;
                pp.SwapEffect = 3 /* D3DSWAPEFFECT_COPY */;
                pp.hDeviceWindow = desk;
                pp.Windowed = TRUE;
                pp.Flags = 0x10u /* D3DPRESENTFLAG_VIDEO */;
                pp.PresentationInterval = 0x80000000u /* D3DPRESENT_INTERVAL_IMMEDIATE */;
                void *fn_create = nullptr;
                if (tt_peek_com_slot(d3d9, 16, &fn_create, true) && tt_code_callable(fn_create)) {
                    typedef HRESULT (WINAPI *cdev_t)(void *, UINT, DWORD, HWND, DWORD, D3D9_PP_ *, tt::IUnknown **);
                    auto pCreateDev = reinterpret_cast<cdev_t>(fn_create);
                    tt::IUnknown *dev9 = nullptr;
                    HRESULT dhr;
                    {
                        tt::AppCall app;
                        dhr = pCreateDev(d3d9, 0, 1 /* D3DDEVTYPE_HAL */, desk,
                                         0x40u | 0x04u /* D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED */,
                                         &pp, &dev9);
                    }
                    if (dhr < 0 || !dev9) {
                        dev9 = nullptr;
                        tt::AppCall app;
                        dhr = pCreateDev(d3d9, 0, 1, desk, 0x20u | 0x04u /* SOFTWARE | MULTITHREADED */, &pp, &dev9);
                    }
                    if (dhr >= 0 && dev9) {
                        tt::UnwindUndo dev_undo(dev9, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); });
                        HRESULT rhr;
                        { tt::AppCall app; rhr = raw->ResetDevice(dev9, token); }
                        if (rhr >= 0) dm_ready = true;
                        dev_undo.end();
                        tt::com_release_safe(dev9);
                    }
                }
                d3d9_undo.end();
                tt::com_release_safe(d3d9);
            } else if (d3d9) {
                tt::com_release_safe(d3d9);
            }
        }
        if (!dm_ready) {
            if (d3d9_mod) {
                HMODULE drop = d3d9_mod;
                d3d9_mod = nullptr;
                mod_undo.held(nullptr);
                if (pFreeLib) { tt::AppCall app; pFreeLib(drop); }
            }
            if (auto *soft = new (std::nothrow) EvrSoftD3D9Device()) {
                tt::UnwindUndo soft_undo(soft, [](void *p) { if (p && !tt_unwind_ending) static_cast<EvrSoftD3D9Device *>(p)->Release(); });
                { tt::AppCall app; raw->ResetDevice(soft, token); }
                soft_undo.end();
                soft->Release();
            }
        }
        EvrComBox<IDirect3DDeviceManager9_evr> *box = new (std::nothrow) EvrComBox<IDirect3DDeviceManager9_evr>(raw);
        if (!box) {
            raw_undo.end();
            raw->Release();
            mod_undo.end();
            if (d3d9_mod && pFreeLib) { tt::AppCall app; pFreeLib(d3d9_mod); }
            return nullptr;
        }
        raw_undo.end();
        EvrComBox<IDirect3DDeviceManager9_evr> *ret = nullptr;
        HMODULE drop_mod = nullptr;
        {
            MfGuard l(lock_);
            if (!inner_dm_) {
                inner_dm_ = box;
                box = nullptr;
                d3d9_mod_ = d3d9_mod;
                d3d9_mod = nullptr;
            } else {
                drop_mod = d3d9_mod;
                d3d9_mod = nullptr;
            }
            ret = inner_dm_;
            ret->pin();
        }
        if (!drop_mod) mod_undo.end();
        if (box) box->unpin();
        if (drop_mod) {
            mod_undo.end();
            if (pFreeLib) { tt::AppCall app; pFreeLib(drop_mod); }
        }
        return ret;
    }
    HRESULT WINAPI TT_NOSP inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        auto ret = [&](void *p) -> HRESULT {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
            AddRef();
            return tt_com_qi_publish_ref(out, p, static_cast<IMFVideoPresenter_ *>(this));
        };
        if (guid_eq(g, IID_IMFVideoDeviceID_)) return ret(&dev_id_);
        if (guid_eq(g, IID_IMFVideoDisplayControl)) return ret(&display_);
        if (guid_eq(g, IID_IMFTopologyServiceLookupClient_)) return ret(&lookup_client_);
        if (guid_eq(g, IID_IMFGetService)) return ret(&get_service_);
        if (guid_eq(g, IID_IDirectXVideoMemoryConfiguration_evr)) return ret(&mem_config_);
        if (guid_eq(g, IID_IQualProp_evr)) return ret(&qual_prop_);
        if (guid_eq(g, IID_IMFVideoPositionMapper_)) return ret(&pos_mapper_);
        if (guid_eq(g, IID_IMFRateSupport)) return ret(&rate_support_);
        if (guid_eq(g, IID_IMFQualityAdvise_evr)) return ret(&quality_advise_);
        if (guid_eq(g, IID_IMFQualityAdviseLimits_evr)) return ret(&quality_limits_);
        if (guid_eq(g, IID_IDirect3DDeviceManager9_evr)) return ret(&d3d_mgr_);
        if ((!outer() && guid_eq(g, IID_IUnknown)) || guid_eq(g, IID_IMFClockStateSink) || guid_eq(g, IID_IMFVideoPresenter_))
            return ret(static_cast<IMFVideoPresenter_ *>(this));
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP OnClockStart(LONGLONG, LONGLONG) override { MfGuard l(lock_); clock_state_ = MFCLOCK_STATE_RUNNING; return S_OK; }
    HRESULT WINAPI TT_NOSP OnClockStop(LONGLONG) override { MfGuard l(lock_); clock_state_ = MFCLOCK_STATE_STOPPED; return S_OK; }
    HRESULT WINAPI TT_NOSP OnClockPause(LONGLONG) override { MfGuard l(lock_); clock_state_ = MFCLOCK_STATE_PAUSED; return S_OK; }
    HRESULT WINAPI TT_NOSP OnClockRestart(LONGLONG) override { MfGuard l(lock_); clock_state_ = MFCLOCK_STATE_RUNNING; return S_OK; }
    HRESULT WINAPI TT_NOSP OnClockSetRate(LONGLONG, float rate) override { MfGuard l(lock_); rate_ = rate; return S_OK; }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR) override
    {
        if (msg > 7 /* MFVP_MESSAGE_CANCELSTEP */) return E_INVALIDARG;
        {
            MfGuard l(lock_);
            if (shutdown_ && (msg == 1 /* INVALIDATEMEDIATYPE */ || msg == 2 /* PROCESSINPUTNOTIFY */ || msg == 3 /* BEGINSTREAMING */))
                return MF_E_SHUTDOWN;
        }
        if (msg == 1 /* MFVP_MESSAGE_INVALIDATEMEDIATYPE */) {
            tt::CallRefs refs;
            inner_addref();
            refs.hold(this, [](void *p) { static_cast<EvrVideoPresenter *>(p)->inner_release(); });
            EvrComBox<IMFTransform_> *mb = nullptr;
            { MfGuard l(lock_); mb = mixer_; if (mb) mb->pin(); }
            if (!mb) return MF_E_INVALIDREQUEST;
            refs.hold(mb, [](void *q) { static_cast<EvrComBox<IMFTransform_> *>(q)->unpin(); });
            apply_dst_to_mixer_type(mb->ptr);
        }
        if (msg == 2 /* MFVP_MESSAGE_PROCESSINPUTNOTIFY */) {
            tt::CallRefs refs;
            inner_addref();
            refs.hold(this, [](void *p) { static_cast<EvrVideoPresenter *>(p)->inner_release(); });
            auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
            EvrComBox<IMFTransform_> *mb = nullptr;
            UINT w = 0, h = 0;
            {
                MfGuard l(lock_);
                mb = mixer_;
                if (mb) mb->pin();
                w = w_;
                h = h_;
            }
            if (mb) {
                refs.hold(mb, [](void *q) { static_cast<EvrComBox<IMFTransform_> *>(q)->unpin(); });
                IMFTransform_ *m = mb->ptr;
                UINT in_w = w, in_h = h;
                UINT aw = 0, ah = 0;
                if (m && tt_probe_com_iface(m, 26, true)) {
                    IMFMediaType_ *it = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = m->GetInputCurrentType(0, &it); }
                    if (ghr >= 0 && it) {
                        hold_c(it);
                        if (tt_probe_com_iface(it, 33, true)) {
                            ULONGLONG ifs = 0;
                            if (mf_get_u64(it, MF_MT_FRAME_SIZE, &ifs) >= 0 && ifs) {
                                in_w = (UINT)(ifs >> 32);
                                in_h = (UINT)ifs;
                            }
                            MFVideoArea_ ga{};
                            if (mf_get_blob(it, MF_MT_GEOMETRIC_APERTURE, (BYTE *)&ga, sizeof ga) >= 0 && ga.cx > 0 && ga.cy > 0) {
                                aw = (UINT)ga.cx;
                                ah = (UINT)ga.cy;
                            } else {
                                UINT pe = 0;
                                if (mf_get_u32(it, MF_MT_PAN_SCAN_ENABLED, &pe) >= 0 && pe &&
                                    mf_get_blob(it, MF_MT_PAN_SCAN_APERTURE, (BYTE *)&ga, sizeof ga) >= 0 && ga.cx > 0 && ga.cy > 0) {
                                    aw = (UINT)ga.cx;
                                    ah = (UINT)ga.cy;
                                }
                            }
                        }
                        refs.undo(it);
                    }
                    if (!in_w || !in_h) {
                        IMFMediaType_ *ot = nullptr;
                        { tt::AppCall app; ghr = m->GetOutputCurrentType(0, &ot); }
                        if (ghr >= 0 && ot) {
                            hold_c(ot);
                            if (tt_probe_com_iface(ot, 33, true)) {
                                ULONGLONG fs = 0;
                                if (mf_get_u64(ot, MF_MT_FRAME_SIZE, &fs) >= 0 && fs) {
                                    in_w = (UINT)(fs >> 32);
                                    in_h = (UINT)fs;
                                }
                                if (!aw || !ah) {
                                    MFVideoArea_ ga{};
                                    if (mf_get_blob(ot, MF_MT_GEOMETRIC_APERTURE, (BYTE *)&ga, sizeof ga) >= 0 && ga.cx > 0 && ga.cy > 0) {
                                        aw = (UINT)ga.cx;
                                        ah = (UINT)ga.cy;
                                    }
                                }
                            }
                            refs.undo(ot);
                        }
                    }
                }
                HRESULT res = S_OK;
                w = in_w; h = in_h;
                if (m && tt_probe_com_iface(m, 26, true) && w > 0 && h > 0) {
                    if (!aw || aw > w) aw = w;
                    if (!ah || ah > h) ah = h;
                    uint64_t total64 = (uint64_t)w * h * 4;
                    if (total64 <= UINT32_MAX && total64 <= SIZE_MAX) {
                        IMFSample_ *out_sample = nullptr;
                        IMFMediaBuffer_ *out_buf = nullptr;
                        if (tt_mf_create_sample(&out_sample) >= 0 && out_sample) {
                            hold_c(out_sample);
                            if (tt_mf_create_memory_buffer((DWORD)total64, &out_buf) >= 0 && out_buf) {
                                hold_c(out_buf);
                                out_sample->AddBuffer(out_buf);
                                MFT_OUTPUT_DATA_BUFFER_ odb{};
                                odb.dwStreamID = 0;
                                odb.pSample = out_sample;
                                DWORD status = 0;
                                HRESULT phr;
                                { tt::AppCall app; phr = m->ProcessOutput(0, 1, &odb, &status); }
                                if (odb.pEvents) hold_c(odb.pEvents);
                                if (phr >= 0) {
                                    LONGLONG ts = 0;
                                    out_sample->GetSampleTime(&ts);
                                    BYTE *src = nullptr;
                                    DWORD max_l = 0, cur_l = 0;
                                    size_t rgb_len = (size_t)aw * ah * 4;
                                    std::unique_ptr<BYTE, decltype(&free)> rgb((BYTE *)calloc(1, rgb_len), &free);
                                    if (!rgb) {
                                        res = E_OUTOFMEMORY;
                                    } else {
                                        if (out_buf->Lock(&src, &max_l, &cur_l) >= 0 && src) {
                                            size_t src_stride = (size_t)w * 4;
                                            size_t dst_stride = (size_t)aw * 4;
                                            if (cur_l >= src_stride * ah) {
                                                for (UINT y = 0; y < ah; y++) {
                                                    memcpy(rgb.get() + (size_t)(ah - 1 - y) * dst_stride,
                                                           src + (size_t)y * src_stride, dst_stride);
                                                }
                                            }
                                            out_buf->Unlock();
                                        }
                                        std::unique_ptr<BYTE, decltype(&free)> old_rgb(nullptr, &free);
                                        {
                                            MfGuard l(lock_);
                                            frame_w_ = aw;
                                            frame_h_ = ah;
                                            frame_ts_ = ts;
                                            old_rgb.swap(frame_rgb32_);
                                            frame_rgb32_.swap(rgb);
                                            frame_rgb32_len_ = rgb_len;
                                        }
                                    }
                                }
                                if (odb.pEvents) refs.undo(odb.pEvents);
                                refs.undo(out_buf);
                            } else {
                                res = E_OUTOFMEMORY;
                            }
                            refs.undo(out_sample);
                        } else {
                            res = E_OUTOFMEMORY;
                        }
                    }
                }
                return res;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentMediaType(IMFFormatMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = nullptr;
        EvrComBox<IMFFormatMediaType_> *mt = nullptr;
        {
            MfGuard l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            mt = media_type_;
            if (mt) mt->pin();
        }
        if (!mt) return MF_E_NOT_INITIALIZED;
        tt::CallRefs refs;
        refs.hold(mt, [](void *p) { static_cast<EvrComBox<IMFFormatMediaType_> *>(p)->unpin(); });
        IMFFormatMediaType_ *v = mt->ptr;
        if (!v || !tt::com_addref_safe(v)) return E_UNEXPECTED_;
        refs.hold(v, [](void *p) { tt::com_release_safe(static_cast<IMFFormatMediaType_ *>(p)); });
        refs.undo(mt);
        if (!tt_poke(type, v)) return E_POINTER;
        refs.give(v);
        return S_OK;
    }
};

static WINAPI TT_NOSP __attribute__((noinline)) HRESULT presenter_qi_ms(EvrVideoPresenter *p, const GUID &iid, void **out)
{
    if (__builtin_expect(p->outer() != nullptr, 0))
        return tt_com_outer_qi(p->outer(), tt_refiid_ptr(iid), out);
    return p->inner_qi(iid, out);
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG presenter_addref_ms(EvrVideoPresenter *p)
{
    if (__builtin_expect(!p->outer(), 1)) return p->inner_addref();
    return agg_addref_outer_ms(p->outer());
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG presenter_inner_release_ms(EvrVideoPresenter *p)
{
    return p->inner_release();
}
static WINAPI TT_NOSP __attribute__((noinline)) ULONG presenter_release_ms(EvrVideoPresenter *p)
{
    if (__builtin_expect(!p->outer(), 1)) return presenter_inner_release_ms(p);
    return agg_release_outer_ms(p->outer());
}
static WINAPI __attribute__((noinline, cold)) void unpin_dm_drop_ms(EvrComBox<IDirect3DDeviceManager9_evr> *b)
{
    IDirect3DDeviceManager9_evr *p = b->ptr;
    delete b;
    tt::com_release_safe(p);
}
static inline __attribute__((always_inline)) void unpin_dm_fast(EvrComBox<IDirect3DDeviceManager9_evr> *b)
{
    if (__builtin_expect(__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
        unpin_dm_drop_ms(b);
}

HRESULT WINAPI TT_NOSP PresenterDeviceId::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterDeviceId::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterDeviceId::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterDisplay::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterDisplay::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterDisplay::Release() { return presenter_release_ms(p_); }
HRESULT WINAPI PresenterDisplay::GetNativeVideoSize(SIZE *video, SIZE *ar)
{
    if (!video && !ar) return E_POINTER;
    UINT w = 0, h = 0, pn = 1, pd = 1;
    {
        MfGuard l(p_->lock_);
        if (p_->shutdown_) return MF_E_SHUTDOWN;
        w = p_->w_; h = p_->h_; pn = p_->par_n_; pd = p_->par_d_;
    }
    if (video) { video->cx = (LONG)w; video->cy = (LONG)h; }
    if (ar) {
        uint64_t ax = (uint64_t)w * pn, ay = (uint64_t)h * pd;
        if (ax && ay) {
            uint64_t a = ax, b = ay;
            while (b) { uint64_t t = a % b; a = b; b = t; }
            ax /= a;
            ay /= a;
        }
        while (ax > (uint64_t)INT32_MAX || ay > (uint64_t)INT32_MAX) { ax >>= 1; ay >>= 1; }
        ar->cx = (LONG)ax; ar->cy = (LONG)ay;
    }
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::GetIdealVideoSize(SIZE *min, SIZE *max)
{
    if (!min && !max) return E_POINTER;
    UINT w = 0, h = 0;
    {
        MfGuard l(p_->lock_);
        if (p_->shutdown_) return MF_E_SHUTDOWN;
        w = p_->w_; h = p_->h_;
    }
    if (min) { min->cx = 1; min->cy = 1; }
    if (max) { max->cx = (LONG)w; max->cy = (LONG)h; }
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    if (dst) {
        MfGuard l(p_->lock_);
        if (!p_->hwnd_) return E_POINTER;
    }
    MFVideoNormalizedRect_ src_loc = {};
    RECT dst_loc = {};
    if (src) {
        if (!tt_peek_copy(&src_loc, src, sizeof(src_loc))) return E_POINTER;
        if (!valid_norm_rect(&src_loc) || src_loc.left >= src_loc.right || src_loc.top >= src_loc.bottom) return E_INVALIDARG;
    }
    if (dst) {
        if (!tt_peek_copy(&dst_loc, dst, sizeof(dst_loc))) return E_POINTER;
        if (dst_loc.left > dst_loc.right || dst_loc.top > dst_loc.bottom) return E_INVALIDARG;
    }
    EvrComBox<IMFTransform_> *mb = nullptr;
    bool update_dst_type = false;
    {
        MfGuard l(p_->lock_);
        if (dst && !p_->hwnd_) return E_POINTER;
        if (src) p_->src_ = src_loc;
        if (dst) {
            p_->dst_ = dst_loc;
            if (p_->media_type_) update_dst_type = true;
        }
        if ((src || update_dst_type) && p_->mixer_) {
            mb = p_->mixer_;
            mb->pin();
        }
    }
    if (mb) {
        p_->inner_addref();
        tt::UnwindUndo self_undo(p_, [](void *x) { static_cast<EvrVideoPresenter *>(x)->inner_release(); });
        tt::UnwindUndo mb_undo(mb, [](void *p) { if (p && !tt_unwind_ending) ((EvrComBox<IMFTransform_> *)p)->unpin(); });
        if (src && mb->ptr && tt_probe_com_iface(mb->ptr, 9, true)) {
            IMFAttributes_ *ma = nullptr;
            HRESULT ahr;
            { tt::AppCall app; ahr = mb->ptr->GetAttributes(&ma); }
            if (ahr >= 0 && ma) {
                tt::UnwindUndo ma_undo(ma, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((IMFAttributes_ *)p); });
                if (tt_probe_com_iface(ma, 27, true)) {
                    static constexpr GUID VIDEO_ZOOM_RECT_ = { 0x7aaa1638, 0x1b7f, 0x4c93, { 0xbd, 0x89, 0x5b, 0x9c, 0x9f, 0xb6, 0xfc, 0xf0 } };
                    mf_set_blob_raw(ma, VIDEO_ZOOM_RECT_, (const BYTE *)&src_loc, sizeof src_loc);
                }
                ma_undo.end();
                tt::com_release_safe(ma);
            }
        }
        if (update_dst_type) p_->apply_dst_to_mixer_type(mb->ptr);
        mb_undo.end();
        mb->unpin();
        self_undo.end();
        p_->inner_release();
    }
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst)
{
    if (!src || !dst) return E_POINTER;
    MFVideoNormalizedRect_ sl = {};
    RECT dl = {};
    { MfGuard l(p_->lock_); sl = p_->src_; dl = p_->dst_; }
    *src = sl;
    *dst = dl;
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::SetAspectRatioMode(DWORD mode)
{
    if (mode & ~0x7u) return E_INVALIDARG;
    MfGuard l(p_->lock_);
    p_->ar_mode_ = mode;
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::GetAspectRatioMode(DWORD *mode)
{
    if (!mode) return E_POINTER;
    DWORD m = 0;
    { MfGuard l(p_->lock_); m = p_->ar_mode_; }
    *mode = m;
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::SetVideoWindow(HWND hwnd)
{
    if (!hwnd) return E_INVALIDARG;
    static void *is_win_slot;
    auto is_win = (BOOL (WINAPI *)(HWND))tt_cached_builtin(&is_win_slot, "user32", "IsWindow");
    if (is_win && !is_win(hwnd)) return E_INVALIDARG;
    MfGuard l(p_->lock_);
    p_->hwnd_ = hwnd;
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::GetVideoWindow(HWND *hwnd)
{
    if (!hwnd) return E_POINTER;
    HWND hw = nullptr;
    { MfGuard l(p_->lock_); hw = p_->hwnd_; }
    *hwnd = hw;
    return S_OK;
}
HRESULT WINAPI TT_NOSP PresenterDisplay::RepaintVideo()
{
    MfGuard l(p_->lock_);
    return p_->shutdown_ ? MF_E_SHUTDOWN : S_OK;
}
HRESULT WINAPI PresenterDisplay::GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time)
{
    if (!bih || !dib || !size) return E_POINTER;
    DWORD bih_sz = 0;
    if (!tt_mem_writable(bih, sizeof(*bih)) || !tt_peek_copy(&bih_sz, &bih->biSize, sizeof bih_sz) ||
        !tt_poke(dib, (BYTE *)nullptr) || !tt_poke(size, (DWORD)0))
        return E_POINTER;
    if (time && !tt_mem_writable(time, sizeof(*time))) return E_POINTER;
    if (bih_sz != sizeof *bih) return E_INVALIDARG;
    std::unique_ptr<BYTE, decltype(&free)> copy(nullptr, &free);
    size_t copy_len = 0;
    UINT w = 0, h = 0;
    LONGLONG ts = 0;
    {
        MfGuard l(p_->lock_);
        if (!p_->frame_rgb32_ || !p_->frame_rgb32_len_ || !p_->frame_w_ || !p_->frame_h_)
            return MF_E_NO_VIDEO_SAMPLE_AVAILABLE;
        w = p_->frame_w_;
        h = p_->frame_h_;
        ts = p_->frame_ts_;
        copy_len = p_->frame_rgb32_len_;
        copy.reset((BYTE *)malloc(copy_len));
        if (!copy) return E_OUTOFMEMORY;
        memcpy(copy.get(), p_->frame_rgb32_.get(), copy_len);
    }
    BYTE *mem = (BYTE *)tt_CoTaskMemAlloc(copy_len);
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, copy.get(), copy_len);
    BITMAPINFOHEADER_ out_bih{};
    out_bih.biSize = sizeof out_bih;
    out_bih.biWidth = (LONG)w;
    out_bih.biHeight = (LONG)h;
    out_bih.biPlanes = 1;
    out_bih.biBitCount = 32;
    out_bih.biCompression = 0 /* BI_RGB */;
    out_bih.biSizeImage = (DWORD)copy_len;
    if (!tt_poke_copy(bih, &out_bih, sizeof out_bih) ||
        !tt_poke(size, (DWORD)copy_len) ||
        (time && !tt_poke_copy(time, &ts, sizeof ts)) ||
        !tt_poke(dib, mem)) {
        tt_CoTaskMemFree(mem);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP PresenterDisplay::SetBorderColor(DWORD color) { MfGuard l(p_->lock_); p_->border_ = color; return S_OK; }
HRESULT WINAPI TT_NOSP PresenterDisplay::GetBorderColor(DWORD *color)
{
    if (!color) return E_POINTER;
    DWORD clr = 0;
    { MfGuard l(p_->lock_); clr = p_->border_; }
    *color = clr;
    return S_OK;
}
HRESULT WINAPI TT_NOSP PresenterDisplay::SetRenderingPrefs(DWORD flags) { if (flags & ~0x1FFu) return E_INVALIDARG; MfGuard l(p_->lock_); p_->prefs_ = flags; return S_OK; }
HRESULT WINAPI TT_NOSP PresenterDisplay::GetRenderingPrefs(DWORD *flags)
{
    if (!flags) return E_POINTER;
    DWORD fl = 0;
    { MfGuard l(p_->lock_); fl = p_->prefs_; }
    *flags = fl;
    return S_OK;
}
HRESULT WINAPI PresenterDisplay::SetFullscreen(BOOL) { return E_NOTIMPL; }
HRESULT WINAPI PresenterDisplay::GetFullscreen(BOOL *full) { if (!full) return E_POINTER; *full = FALSE; return E_NOTIMPL; }

HRESULT WINAPI TT_NOSP PresenterLookupClient::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterLookupClient::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterLookupClient::Release() { return presenter_release_ms(p_); }
HRESULT WINAPI PresenterLookupClient::InitServicePointers(IMFTopologyServiceLookup_ *lookup)
{
    if (!lookup || !tt_probe_com_iface(lookup, 4, true)) return E_POINTER;
    p_->inner_addref();
    tt::CallRefs refs;
    refs.hold(p_, [](void *q) { static_cast<EvrVideoPresenter *>(q)->inner_release(); });
    auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
    IMFTransform_ *mixer = nullptr;
    tt::IUnknown *clock_unk = nullptr, *events = nullptr;
    DWORD n = 1;
    HRESULT lhr;
    auto call_lookup = [lookup](const GUID &svc, const GUID &iid, void **out, DWORD *cnt) -> HRESULT {
        tt::StackGuid sg_svc(svc);
        tt::StackGuid sg_iid(iid);
        if (!sg_svc || !sg_iid) return E_OUTOFMEMORY;
        tt::AppCall app;
        return lookup->LookupService(4 /* ALL */, 0, sg_svc, sg_iid, out, cnt);
    };
    /* the host's event sink is required (the clock is not): without one the presenter stays unconnected */
    lhr = call_lookup(MR_VIDEO_RENDER_SERVICE, IID_IMediaEventSink_evr, (void **)&events, &n);
    if (lhr < 0) return lhr;
    if (n && events) { hold_c(events); refs.undo(events); }
    n = 1;
    lhr = call_lookup(MR_VIDEO_MIXER_SERVICE_, IID_IMFTransform, (void **)&mixer, &n);
    if (lhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (lhr < 0 || !n) mixer = nullptr;
    if (mixer) hold_c(mixer);
    n = 1;
    lhr = call_lookup(MR_VIDEO_RENDER_SERVICE, IID_IMFClock, (void **)&clock_unk, &n);
    if (lhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (lhr < 0 || !n) clock_unk = nullptr;
    IMFPresentationClock_ *clock = nullptr;
    if (clock_unk) {
        hold_c(clock_unk);
        if (tt_probe_com_iface(clock_unk, 3, true)) {
            HRESULT qhr = mf_qi(clock_unk, IID_IMFPresentationClock, (void **)&clock);
            if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (qhr < 0) clock = nullptr;
            if (clock) hold_c(clock);
        }
        refs.undo(clock_unk);
    }
    EvrComBox<IMFTransform_> *next_m = nullptr;
    UINT init_w = 0, init_h = 0, init_pn = 1, init_pd = 1;
    if (mixer) {
        if (tt_probe_com_iface(mixer, 26, true)) {
            IMFAttributes_ *ma = nullptr;
            HRESULT ahr;
            { tt::AppCall app; ahr = mixer->GetAttributes(&ma); }
            if (ahr >= 0 && ma) {
                hold_c(ma);
                if (tt_probe_com_iface(ma, 33, true)) {
                    static constexpr GUID VIDEO_ZOOM_RECT_ = { 0x7aaa1638, 0x1b7f, 0x4c93, { 0xbd, 0x89, 0x5b, 0x9c, 0x9f, 0xb6, 0xfc, 0xf0 } };
                    MFVideoNormalizedRect_ rc;
                    { MfGuard l(p_->lock_); rc = p_->src_; }
                    mf_set_blob_raw(ma, VIDEO_ZOOM_RECT_, (const BYTE *)&rc, sizeof rc);
                }
                refs.undo(ma);
            }
            IMFMediaType_ *it = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = mixer->GetInputCurrentType(0, &it); }
            if (ihr >= 0 && it) {
                hold_c(it);
                if (tt_probe_com_iface(it, 33, true)) {
                    ULONGLONG fs = 0, par = 0;
                    if (mf_get_u64(it, MF_MT_FRAME_SIZE, &fs) >= 0 && fs) { init_w = (UINT)(fs >> 32); init_h = (UINT)fs; }
                    if (mf_get_u64(it, MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0 && (par >> 32) && (UINT)par) {
                        init_pn = (UINT)(par >> 32); init_pd = (UINT)par;
                    }
                }
                refs.undo(it);
            }
        }
        next_m = new (std::nothrow) EvrComBox<IMFTransform_>(mixer);
        if (!next_m) return E_OUTOFMEMORY;
        refs.give(mixer);
    }
    if (clock) refs.give(clock);
    EvrComBox<IMFTransform_> *old_m = nullptr;
    IMFPresentationClock_ *old_c = nullptr;
    {
        MfGuard l(p_->lock_);
        p_->shutdown_ = false;
        old_m = p_->mixer_; p_->mixer_ = next_m;
        old_c = p_->clock_; p_->clock_ = clock;
        if (init_w && init_h) { p_->w_ = init_w; p_->h_ = init_h; p_->par_n_ = init_pn; p_->par_d_ = init_pd; }
    }
    if (old_c) hold_c(old_c);
    if (old_m) old_m->unpin();
    if (old_c) refs.undo(old_c);
    return S_OK;
}
HRESULT WINAPI PresenterLookupClient::ReleaseServicePointers()
{
    EvrComBox<IMFTransform_> *old_m = nullptr;
    IMFPresentationClock_ *old_c = nullptr;
    EvrComBox<IMFFormatMediaType_> *old_t = nullptr;
    std::unique_ptr<BYTE, decltype(&free)> old_rgb(nullptr, &free);
    {
        MfGuard l(p_->lock_);
        p_->shutdown_ = true;
        old_m = p_->mixer_; p_->mixer_ = nullptr;
        old_c = p_->clock_; p_->clock_ = nullptr;
        old_t = p_->media_type_; p_->media_type_ = nullptr;
        old_rgb.swap(p_->frame_rgb32_);
        p_->frame_rgb32_len_ = 0;
        p_->frame_w_ = 0;
        p_->frame_h_ = 0;
    }
    old_rgb.reset();
    if (old_m || old_c || old_t) {
        tt::CallRefs refs;
        if (old_t) refs.hold(old_t, [](void *q) { static_cast<EvrComBox<IMFFormatMediaType_> *>(q)->unpin(); });
        if (old_c) refs.hold(old_c, [](void *q) { tt::com_release_safe(static_cast<IMFPresentationClock_ *>(q)); });
        if (old_m) old_m->unpin();
        if (old_c) refs.undo(old_c);
        if (old_t) refs.undo(old_t);
    }
    return S_OK;
}

HRESULT WINAPI TT_NOSP PresenterGetService::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterGetService::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterGetService::Release() { return presenter_release_ms(p_); }
HRESULT WINAPI TT_NOSP PresenterGetService::GetService(const GUID &service, const GUID &iid, void **out)
{
    GUID iid_g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &iid_g)) return E_POINTER;
    const GUID *psvc = tt_refiid_ptr(service);
    GUID svc_g{};
    if (!psvc || !tt_peek_copy(&svc_g, psvc, sizeof svc_g)) return E_INVALIDARG;
    if (guid_eq(svc_g, MR_VIDEO_RENDER_SERVICE)) {
        if (guid_eq(iid_g, IID_IMFVideoDisplayControl) || guid_eq(iid_g, IID_IMFVideoPresenter_) || guid_eq(iid_g, IID_IMFClockStateSink) ||
            guid_eq(iid_g, IID_IMFVideoPositionMapper_) || guid_eq(iid_g, IID_IMFTopologyServiceLookupClient_) ||
            guid_eq(iid_g, IID_IQualProp_evr) || guid_eq(iid_g, IID_IMFRateSupport) || guid_eq(iid_g, IID_IMFGetService) ||
            guid_eq(iid_g, IID_IMFVideoDeviceID_) || guid_eq(iid_g, IID_IMFQualityAdvise_evr) ||
            guid_eq(iid_g, IID_IMFQualityAdviseLimits_evr) || guid_eq(iid_g, IID_IDirect3DDeviceManager9_evr))
            return presenter_qi_ms(p_, iid_g, out);
        return E_NOINTERFACE;
    }
    if (guid_eq(svc_g, MR_VIDEO_ACCELERATION_SERVICE_)) {
        if (guid_eq(iid_g, IID_IDirectXVideoMemoryConfiguration_evr) || guid_eq(iid_g, IID_IDirect3DDeviceManager9_evr))
            return presenter_qi_ms(p_, iid_g, out);
        return E_NOINTERFACE;
    }
    return MF_E_UNSUPPORTED_SERVICE;
}

HRESULT WINAPI TT_NOSP PresenterQualProp::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterQualProp::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterQualProp::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterPosMapper::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterPosMapper::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterPosMapper::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterRateSupport::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterRateSupport::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterRateSupport::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterQualityAdvise::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterQualityAdvise::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterQualityAdvise::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterQualityLimits::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterQualityLimits::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterQualityLimits::Release() { return presenter_release_ms(p_); }

HRESULT WINAPI TT_NOSP PresenterD3DManager::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterD3DManager::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterD3DManager::Release() { return presenter_release_ms(p_); }
HRESULT WINAPI TT_NOSP PresenterD3DManager::ResetDevice(tt::IUnknown *device, UINT token)
{
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->ResetDevice(device, token);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::OpenDeviceHandle(HANDLE *handle)
{
    if (!handle) return E_POINTER;
    *handle = nullptr;
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->OpenDeviceHandle(handle);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::CloseDeviceHandle(HANDLE handle)
{
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->CloseDeviceHandle(handle);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::TestDevice(HANDLE handle)
{
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->TestDevice(handle);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::LockDevice(HANDLE handle, void **device, BOOL block)
{
    if (device) *device = nullptr;
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->LockDevice(handle, device, block);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::UnlockDevice(HANDLE handle, BOOL save_state)
{
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->UnlockDevice(handle, save_state);
    unpin_dm_fast(b);
    return hr;
}
HRESULT WINAPI TT_NOSP PresenterD3DManager::GetVideoService(HANDLE handle, const GUID &riid, void **service)
{
    if (service) *service = nullptr;
    auto *b = p_->ensure_dm();
    if (!b) return E_NOTIMPL;
    HRESULT hr = b->ptr->GetVideoService(handle, riid, service);
    unpin_dm_fast(b);
    return hr;
}

HRESULT WINAPI TT_NOSP PresenterMemConfig::QueryInterface(const GUID &iid, void **out) { return presenter_qi_ms(p_, iid, out); }
ULONG WINAPI TT_NOSP PresenterMemConfig::AddRef() { return presenter_addref_ms(p_); }
ULONG WINAPI TT_NOSP PresenterMemConfig::Release() { return presenter_release_ms(p_); }
HRESULT WINAPI PresenterMemConfig::GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type)
{
    if (!type) return E_POINTER;
    if (idx == 0) { *type = 1 /* DXVA2_SurfaceType_ProcessorRenderTarget */; return S_OK; }
    if (idx == 1) { *type = 2 /* DXVA2_SurfaceType_D3DRenderTargetTexture */; return S_OK; }
    return MF_E_NO_MORE_TYPES;
}
HRESULT WINAPI TT_NOSP PresenterMemConfig::SetSurfaceType(DWORD type)
{
    if (type > 2) return E_INVALIDARG;
    MfGuard l(p_->lock_);
    p_->surface_type_ = type;
    return S_OK;
}
class VideoSurfaceBuffer;
class VideoSurfaceSvc final : public IMFGetService_ {
    VideoSurfaceBuffer *b_;
public:
    explicit VideoSurfaceSvc(VideoSurfaceBuffer *b) : b_(b) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class VideoSurfaceBuffer final : public tt::Com<VideoSurfaceBuffer, IMFMediaBuffer_> {
public:
    VideoSurfaceSvc svc_{ this };
    tt::IUnknown *surface_;
    DWORD cur_ = 0;
    explicit VideoSurfaceBuffer(tt::IUnknown *s) : surface_(s) {}
    ~VideoSurfaceBuffer() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VideoSurfaceBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *s = self->surface_) {
            self->surface_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(s);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(VideoSurfaceBuffer *b) { destroy(b); }
    LONG own_refs_ = 1;
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    static WINAPI __attribute__((noinline, cold)) ULONG release_cold_ms(VideoSurfaceBuffer *b) { return b->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (guid_eq(g, IID_IMFGetService)) {
            AddRef();
            return tt_com_qi_publish_ref(out, &svc_, static_cast<IMFMediaBuffer_ *>(this));
        }
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    HRESULT WINAPI Lock(BYTE **, DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Unlock() override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetCurrentLength(DWORD *len) override
    {
        DWORD v = __atomic_load_n(&cur_, __ATOMIC_RELAXED);
        return (len && tt_poke<false>(len, v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { __atomic_store_n(&cur_, len, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *) override { return E_NOTIMPL; }
};
HRESULT WINAPI TT_NOSP VideoSurfaceSvc::QueryInterface(const GUID &iid, void **out) { return b_->QueryInterface(iid, out); }
ULONG WINAPI TT_NOSP VideoSurfaceSvc::AddRef() { return b_->AddRef(); }
ULONG WINAPI TT_NOSP VideoSurfaceSvc::Release() { return VideoSurfaceBuffer::release_cold_ms(b_); }
HRESULT WINAPI VideoSurfaceSvc::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    GUID svc_g{}, iid_g{};
    if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
    if (guid_eq(svc_g, MR_BUFFER_SERVICE)) {
        if (!b_->surface_ || !tt_probe_com_iface(b_->surface_, 3, true)) return E_NOINTERFACE;
        tt::AppCall app;
        return b_->surface_->QueryInterface(iid_g, out);
    }
    return MF_E_UNSUPPORTED_SERVICE;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateVideoSampleFromSurface(tt::IUnknown *surface, IMFSample_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    if (surface && !tt_probe_com_iface(surface, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IMFSample_ *sample = nullptr;
    HRESULT hr = tt_mf_create_surface_video_sample(&sample);
    if (hr < 0) return hr;
    refs.hold(sample);
    if (surface) {   /* any object: the buffer's IMFGetService asks it for the interface */
        if (!tt::com_addref_safe(surface)) return E_INVALIDARG;
        refs.hold(surface, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        VideoSurfaceBuffer *buf = new (std::nothrow) VideoSurfaceBuffer(surface);
        if (!buf) return E_OUTOFMEMORY;
        refs.give(surface);
        refs.hold(buf);
        hr = sample->AddBuffer(buf);
        refs.undo(buf);
        if (hr < 0) return hr;
    }
    if (!tt_probe_poke_copy(out, &sample, sizeof(sample))) return E_POINTER;
    refs.give(sample);
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateVideoMixer(tt::IUnknown *owner, const GUID *riid_device, const GUID *riid, void **out)
{
    void *null_p = nullptr;
    if (!out || !tt_probe_poke_copy(out, &null_p, sizeof(null_p))) return E_POINTER;
    GUID gdev{}, giid{};
    if (!riid || !riid_device || !tt_probe_read_guid(riid_device, &gdev) || !tt_probe_read_guid(riid, &giid)) return E_POINTER;
    if (!valid_evr_device_id(gdev)) return E_INVALIDARG;
    if (owner && !(giid == IID_IUnknown)) return E_NOINTERFACE;
    auto *m = new (std::nothrow) EvrVideoMixer;
    if (!m) return E_OUTOFMEMORY;
    if (m->inputs_.empty()) { m->inner_release(); return E_OUTOFMEMORY; }
    return tt::finish_agg(m, owner, giid, out);
}

static WINAPI HRESULT tt_MFCreateVideoPresenter(tt::IUnknown *owner, const GUID *riid_device, const GUID *riid, void **out)
{
    void *null_p = nullptr;
    if (!out || !tt_probe_poke_copy(out, &null_p, sizeof(null_p))) return E_POINTER;
    GUID gdev{}, giid{};
    if (!riid || !riid_device || !tt_probe_read_guid(riid_device, &gdev) || !tt_probe_read_guid(riid, &giid)) return E_POINTER;
    if (!valid_evr_device_id(gdev)) return E_INVALIDARG;
    if (owner && !(giid == IID_IUnknown)) return E_NOINTERFACE;
    return tt::finish_agg(new (std::nothrow) EvrVideoPresenter, owner, giid, out);
}

extern WINAPI long tt_com_apartment(void); /* src/misc.cpp */
static WINAPI HRESULT tt_MFCreateVideoMixerAndPresenter(tt::IUnknown *mixer_owner, tt::IUnknown *presenter_owner,
                                                        const GUID *riid_mixer, void **out_mixer,
                                                        const GUID *riid_presenter, void **out_presenter)
{
    if (!riid_mixer || !out_mixer || !riid_presenter || !out_presenter) return E_POINTER;
    if (!tt_mf_started() && tt_com_apartment() < 0) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    void *null_p = nullptr;
    GUID gm{}, gp{};
    if (!tt_probe_read_guid(riid_mixer, &gm) || !tt_probe_read_guid(riid_presenter, &gp) ||
        !tt_probe_poke_copy(out_mixer, &null_p, sizeof(null_p)) ||
        !tt_probe_poke_copy(out_presenter, &null_p, sizeof(null_p)))
        return E_POINTER;
    void *m = nullptr, *p = nullptr;
    HRESULT hr = tt_MFCreateVideoMixer(mixer_owner, &IID_IDirect3DDevice9_evr, &gm, &m);
    if (hr < 0) return hr;
    hr = tt_MFCreateVideoPresenter(presenter_owner, &IID_IDirect3DDevice9_evr, &gp, &p);
    if (hr < 0) {
        ((tt::IUnknown *)m)->Release();
        return hr;
    }
    if (!tt_probe_poke_copy(out_mixer, &m, sizeof(m)) || !tt_probe_poke_copy(out_presenter, &p, sizeof(p))) {
        (void)tt_probe_poke_copy(out_mixer, &null_p, sizeof(null_p));
        ((tt::IUnknown *)p)->Release();
        ((tt::IUnknown *)m)->Release();
        return E_POINTER;
    }
    return S_OK;
}

TT_EXPORTS("mfplat", mfplat_format,
    TT_X(MFGetAttributesAsBlobSize), TT_X(MFGetAttributesAsBlob), TT_X(MFInitAttributesFromBlob), TT_X(MFWrapMediaType),
    TT_X(MFUnwrapMediaType), TT_X(MFCompareFullToPartialMediaType), TT_X(MFGetStrideForBitmapInfoHeader), TT_X(MFCalculateImageSize),
    TT_X(MFGetPlaneSize), TT_X(MFCopyImage), TT_X(MFFrameRateToAverageTimePerFrame), TT_X(MFAverageTimePerFrameToFrameRate),
    TT_X(MFllMulDiv), TT_X(MFMapDXGIFormatToDX9Format), TT_X(MFMapDX9FormatToDXGIFormat), TT_X(MFCreateMFVideoFormatFromMFMediaType),
    TT_X(MFInitMediaTypeFromMFVideoFormat), TT_X(MFInitVideoFormat), TT_X(MFInitVideoFormat_RGB),
    TT_X(MFConvertColorInfoToDXVA), TT_X(MFConvertColorInfoFromDXVA),
    TT_X(MFCreateVideoMediaTypeFromSubtype), TT_X(MFCreateVideoMediaType), TT_X(MFCreateAudioMediaType),
    TT_X(MFInitMediaTypeFromVideoInfoHeader), TT_X(MFInitMediaTypeFromVideoInfoHeader2),
    TT_X(MFCreateVideoMediaTypeFromVideoInfoHeader), TT_X(MFHeapAlloc), TT_X(MFHeapFree),
    TT_X(MFCreateVideoMediaTypeFromVideoInfoHeader2), TT_X(MFCreateVideoMediaTypeFromBitMapInfoHeader),
    TT_X(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx), TT_X(MFCalculateBitmapImageSize), TT_X(MFGetUncompressedVideoFormat),
    TT_X(MFInitMediaTypeFromMPEG1VideoInfo), TT_X(MFInitMediaTypeFromMPEG2VideoInfo), TT_X(MFInitMediaTypeFromAMMediaType),
    TT_X(MFInitAMMediaTypeFromMFMediaType), TT_X(MFCreateAMMediaTypeFromMFMediaType), TT_X(MFValidateMediaTypeSize),
    TT_X(MFCreateMediaTypeFromRepresentation), TT_X(MFConvertFromFP16Array), TT_X(MFConvertToFP16Array))
/* evr.dll exports the same helpers (Windows forwards most of them to mfplat) */
TT_EXPORTS("evr", evr_format,
    TT_X(MFConvertColorInfoToDXVA), TT_X(MFConvertColorInfoFromDXVA), TT_X(MFCopyImage),
    TT_X(MFCreateVideoMediaType), TT_X(MFCreateVideoMediaTypeFromSubtype),
    TT_X(MFCreateVideoMediaTypeFromVideoInfoHeader), TT_X(MFGetPlaneSize), TT_X(MFGetStrideForBitmapInfoHeader),
    TT_X(MFInitVideoFormat), TT_X(MFInitVideoFormat_RGB), TT_X(MFIsFormatYUV), TT_X(MFCreateVideoMediaTypeFromBitMapInfoHeader),
    TT_X(MFCreateVideoMediaTypeFromVideoInfoHeader2), TT_X(MFGetUncompressedVideoFormat),
    TT_X(MFConvertFromFP16Array), TT_X(MFConvertToFP16Array),
    TT_X(MFCreateVideoSampleFromSurface), TT_X(MFCreateVideoMixer), TT_X(MFCreateVideoPresenter), TT_X(MFCreateVideoMixerAndPresenter))
