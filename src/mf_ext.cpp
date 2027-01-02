/*
 * The rest of mfplat.dll and the high-value rest of mf.dll that no other file holds (the ASF objects
 * are src/mf_ext_asf.cpp):
 *
 *  - serialization: presentation descriptors (MFSerializePresentationDescriptor, the documented one, and
 *    its inverse), media types to/from an IStream, media events to/from a blob, PROPVARIANTs to/from an
 *    IStream; descriptors, types and event attributes ride on MFSerializeAttributesToStream (so IUnknown
 *    attributes are marshaled the same way), the rest is a small tagged little-endian format of
 *    Titania's own (the Windows formats are undocumented and only ever read back by mfplat itself);
 *  - PROPVARIANT helpers (CopyPropVariant, CreatePropVariant, DestroyPropVariant, mf.dll's
 *    Append/Convert/ExtractPropVariant and Copy/MergePropertyStore);
 *  - format helpers (FormatTagFromWfx, ValidateWaveFormat, D3DFORMAT <-> subtype), MFGetMFTMerit,
 *    MFAppendCollection, MFCreateGuid/MFGetRandomNumber (getrandom), MFCreateURLFromPath, platform and
 *    configuration queries (HKCU/HKLM "Software\Microsoft\Windows Media Foundation"), the I/O port,
 *    tracing entry points;
 *  - network helpers (sockaddr compare/format/parse, async host lookup, sockets) on Titania's ws2_32;
 *  - mf.dll: transcode profiles, the transcode sink activate (the matching archive sink) and topology,
 *    WMA/WMV encoder and device source activates, the aggregate source, the credential cache, the proxy
 *    locator, PMP media session/server/host (Titania has no protected process: the in-process objects),
 *    MFReadSequencerSegmentOffset.
 *
 * Most mfplat entries here are undocumented exports Wine leaves as stubs; their signatures follow the
 * documented neighbours (noted at each). No FFmpeg: everything here is plain COM over other builtins.
 * Program callbacks (collections, streams, sources, property stores) are always called outside our locks.
 */
#include "mf_ext.h"
#include "com.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_cold.h"
#include "istream.h"
#include "com_server.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/random.h"
#include "util/oleaut_decl.h"
#include "util/com_alloc.h"
#include "util/fnv1a.h"
#include "util/live_com.h"
#include "util/try_alloc.h"
#include "util/com_publish.h"
namespace {
template <class T> static inline bool mfx_poke_ptr(T **dst, T *val)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(val)));
}
template <class T> static inline bool mfx_poke_u32(T *dst, uint32_t val)
{
    static_assert(sizeof(T) == 4);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), val);
}
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **p) { return tt::com_clear(p); }
static inline bool mfx_poke_u64(QWORD *dst, QWORD val)
{
    return tt_probe_poke_copy(dst, &val, sizeof val);
}
}
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/sysv_lock.h"
#include <pthread.h>
#include <errno.h>
#include <arpa/inet.h>
#include <new>
#include <string>

namespace {
using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}
}
#include <unordered_set>
#include <vector>

namespace tt_mfx {
static ActivateCreateToken *g_retired_activate_tokens = nullptr;
void activate_drain_retired_tokens(void);
TT_RETIRE_DRAIN_HOOK(g_mfx_act_tok_drain_hook, activate_drain_retired_tokens)
static void activate_repush_retired_tokens(void *p)
{
    auto *rem = static_cast<ActivateCreateToken *>(p);
    if (!rem) return;
    ActivateCreateToken *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    ActivateCreateToken *h = __atomic_load_n(&g_retired_activate_tokens, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_activate_tokens, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfx_act_tok_drain_hook);
}
void activate_drain_retired_tokens(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_activate_tokens, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_mfx_act_tok_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, activate_repush_retired_tokens, /*at_end=*/true);
    ActivateCreateToken *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_activate_tokens, (ActivateCreateToken *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ActivateCreateToken *n = nullptr;
        {
            tt::NoStop ns;
            n = list->next_retired;
            repush.held(n);
            list->next_retired = nullptr;
        }
        delete list;
        list = n;
    }
    repush.end();
}
void activate_retire_token(ActivateCreateToken *t)
{
    ActivateCreateToken *h = __atomic_load_n(&g_retired_activate_tokens, __ATOMIC_RELAXED);
    do { t->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_activate_tokens, &h, t, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfx_act_tok_drain_hook);
}
}

using namespace tt_mfattr;
using tt_mfx::ActivateBase;
using tt_mfx::ObjRef;

namespace {

inline HRESULT hresult_from_win32(DWORD e) { return e ? (HRESULT)((e & 0xFFFF) | 0x80070000u) : S_OK; }
constexpr HRESULT E_INVALIDDATA_ = (HRESULT)0x8007000D, DISP_E_BADVARTYPE_ = (HRESULT)0x80020008,
    E_NO_MORE_ITEMS_ = (HRESULT)0x80070103, E_FILE_NOT_FOUND_ = (HRESULT)0x80070002,
    E_HANDLE_ = (HRESULT)0x80070006, E_ACCESSDENIED_ = (HRESULT)0x80070005;


typedef HRESULT (WINAPI *ser_attr_t)(IMFAttributes_ *, DWORD, IStream_ *);
ser_attr_t ser_attrs() { return (ser_attr_t)tt_mfx_fn("mfplat", "MFSerializeAttributesToStream"); }
ser_attr_t deser_attrs() { return (ser_attr_t)tt_mfx_fn("mfplat", "MFDeserializeAttributesFromStream"); }

HRESULT stm_write(IStream_ *s, const void *buf, size_t cb)
{
    return cb ? tt_istream_write_all(s, buf, cb) : S_OK;
}
HRESULT stm_read(IStream_ *s, void *buf, size_t cb)
{
    return cb ? tt_istream_read_exact(s, buf, cb, nullptr, E_INVALIDDATA_) : S_OK;
}
template <class T> HRESULT stm_put(IStream_ *s, T v) { return stm_write(s, &v, sizeof v); }
template <class T> HRESULT stm_get(IStream_ *s, T *v) { return stm_read(s, v, sizeof *v); }

/* the whole content of a (memory) stream */
HRESULT stm_contents(IStream_ *s, tt::TryBuf &out)
{
    uint64_t size = 0;
    HRESULT hr = tt_istream_seek(s, 0, 2 /* STREAM_SEEK_END */, &size);
    if (hr < 0) return hr;
    hr = tt_istream_seek(s, 0, 0 /* STREAM_SEEK_SET */, nullptr);
    if (hr < 0) return hr;
    hr = tt_istream_read_all(s, out, size);
    if (hr < 0) return hr;
    if (out.size() != size) { out.reset(); return E_INVALIDDATA_; }
    return S_OK;
}
/* a memory stream holding `cb` bytes of `data` (guest-safe chunked read), positioned at 0 */
HRESULT stm_from_bytes(const void *data, size_t cb, IStream_ **out)
{
    IStream_ *s = tt_create_memory_stream();
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    if (cb) {
        const uint8_t *p = (const uint8_t *)data;
        uint8_t buf[2048];
        size_t rem = cb;
        while (rem) {
            size_t take = rem < sizeof(buf) ? rem : sizeof(buf);
            if (!tt_peek_copy(buf, p, take)) { hr = E_INVALIDARG; break; }
            hr = stm_write(s, buf, take);
            if (hr < 0) break;
            p += take;
            rem -= take;
        }
    }
    if (hr >= 0) hr = tt_istream_seek(s, 0, 0, nullptr);
    if (hr < 0) { s->Release(); return hr; }
    if (!mfx_poke_ptr(out, s)) { s->Release(); return E_POINTER; }
    return S_OK;
}
/* CoTaskMemAlloc'd copy of `v` for a (DWORD *cb, BYTE **data) out pair */
HRESULT hand_out(const tt::TryBuf &v, DWORD *cb, BYTE **data)
{
    if (v.size() > 0xFFFFFFFFu) return E_OUTOFMEMORY;
    BYTE *p = (BYTE *)co_alloc(v.size() ? v.size() : 1);
    if (!p) return E_OUTOFMEMORY;
    if (v.size()) memcpy(p, v.data(), v.size());
    DWORD sz = (DWORD)v.size();
    if (!mfx_poke_u32(cb, sz) || !mfx_poke_ptr(data, p)) {
        (void)mfx_poke_u32(cb, 0u);
        co_free(p);
        return E_POINTER;
    }
    return S_OK;
}

}   /* namespace */

HRESULT tt_mfx_create_property_store(IPropertyStore_mfx **out)
{
    typedef HRESULT (WINAPI *ps_t)(const GUID *, void **);
    const ps_t create = (ps_t)tt_mfx_fn("propsys", "PSCreateMemoryPropertyStore");
    *out = nullptr;
    return create ? create(&IID_IPropertyStore_mf, (void **)out) : E_FAIL;
}

/* ================================================================== PROPVARIANT serialization
 *
 * Record: WORD vt, WORD 0, then by type: nothing (EMPTY/NULL), the raw value (fixed-size scalars, a
 * CLSID's 16 bytes), DWORD byte count + bytes (strings with their NUL, BSTR without; 0xFFFFFFFF: a NULL
 * pointer), DWORD count + elements (vectors; a VT_VARIANT vector nests records). Readers bound every
 * count and the total they allocate. */

namespace {
constexpr USHORT VT_FILETIME_ = 64;
constexpr uint32_t PV_NULL = 0xFFFFFFFFu;
constexpr int PV_MAX_DEPTH = 4;

size_t pv_fixed_size(USHORT vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_: return 8;
    }
    return 0;
}
bool pv_is_string(USHORT vt) { return vt == VT_LPWSTR || vt == VT_LPSTR || vt == VT_BSTR; }

struct PvOut {
    tt::TryBuf &v;
    bool put(const void *p, size_t n)
    {
        if (n > 0xFFFFFFFFu || v.size() > 0xFFFFFFFFu - n) return false;
        return !n || v.append(p, n);
    }
    HRESULT put_guest(const void *p, size_t n)
    {
        if (n > 0xFFFFFFFFu || v.size() > 0xFFFFFFFFu - n) return E_OUTOFMEMORY;
        const uint8_t *src = (const uint8_t *)p;
        uint8_t buf[2048];
        size_t rem = n;
        while (rem) {
            size_t take = rem < sizeof(buf) ? rem : sizeof(buf);
            if (!tt_peek_copy(buf, src, take)) return E_INVALIDARG;
            if (!v.append(buf, take)) return E_OUTOFMEMORY;
            src += take;
            rem -= take;
        }
        return S_OK;
    }
    bool u32(uint32_t x) { return put(&x, 4); }
};

/* one string element (vt LPWSTR/LPSTR/BSTR) at `ptr` (probed before reading) */
HRESULT pv_put_string(PvOut &o, USHORT vt, const void *ptr)
{
    if (!ptr) return o.u32(PV_NULL) ? S_OK : E_OUTOFMEMORY;
    size_t cb = 0;
    if (vt == VT_LPWSTR) {
        size_t max_u = (PV_NULL - 2u) / sizeof(WCHAR), wlen = 0;
        if (!tt_safe_wcsnlen((const WCHAR *)ptr, max_u, &wlen) || wlen >= max_u) return E_INVALIDARG;
        cb = (wlen + 1) * sizeof(WCHAR);
    } else if (vt == VT_LPSTR) {
        size_t max_s = PV_NULL - 1u, slen = 0;
        if (!tt_safe_strnlen(ptr, 1, max_s, &slen) || slen >= max_s) return E_INVALIDARG;
        cb = slen + 1;
    } else {   /* BSTR: byte length prefix at ptr - 4 */
        uint32_t len = 0;
        if ((uintptr_t)ptr < 4 || !tt_peek_copy(&len, (const uint8_t *)ptr - 4, 4)) return E_INVALIDARG;
        if (len >= PV_NULL || (len && !tt_mem_readable(ptr, len))) return E_INVALIDARG;
        cb = len;
    }
    if (!o.u32((uint32_t)cb)) return E_OUTOFMEMORY;
    return o.put_guest(ptr, cb);
}

HRESULT pv_write(PvOut &o, const PROPVARIANT &p, int depth)
{
    USHORT vt = p.vt, base = vt & VT_TYPEMASK;
    if (vt & (VT_ARRAY | VT_BYREF)) return DISP_E_BADVARTYPE_;
    if ((vt & ~VT_TYPEMASK) != 0 && !(vt & VT_VECTOR)) return DISP_E_BADVARTYPE_;
    uint16_t hdr[2] = { vt, 0 };
    if (!o.put(hdr, sizeof hdr)) return E_OUTOFMEMORY;
    if (!(vt & VT_VECTOR)) {
        if (vt == VT_EMPTY || vt == VT_NULL) return S_OK;
        if (vt == VT_CLSID) {
            if (!p.puuid) return E_INVALIDARG;
            return o.put_guest(p.puuid, 16);
        }
        if (size_t n = pv_fixed_size(vt)) return o.put(&p.ulVal, n) ? S_OK : E_OUTOFMEMORY;
        if (pv_is_string(vt)) return pv_put_string(o, vt, p.pwszVal);
        if (vt == VT_BLOB) {
            if (p.blob.cbSize && (!p.blob.pBlobData || !tt_mem_readable(p.blob.pBlobData, p.blob.cbSize))) return E_INVALIDARG;
            if (!o.u32(p.blob.cbSize)) return E_OUTOFMEMORY;
            return o.put_guest(p.blob.pBlobData, p.blob.cbSize);
        }
        return DISP_E_BADVARTYPE_;
    }
    ULONG n = p.blob.cbSize;
    const uint8_t *elems = p.blob.pBlobData;
    if (n && !elems) return E_INVALIDARG;
    if (!o.u32(n)) return E_OUTOFMEMORY;
    size_t es = base == VT_CLSID ? 16 : pv_fixed_size(base);
    if (es) {
        size_t total = 0;
        if (!tt::checked_mul((size_t)n, es, &total)) return E_INVALIDARG;
        if (total && !tt_mem_readable(elems, total)) return E_INVALIDARG;
        return o.put_guest(elems, total);
    }
    if (pv_is_string(base)) {
        size_t total = 0;
        if (!tt::checked_mul((size_t)n, sizeof(void *), &total)) return E_INVALIDARG;
        if (total && !tt_mem_readable(elems, total)) return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) {
            void *s = nullptr;
            if (!tt_peek_copy(&s, elems + (size_t)i * sizeof(void *), sizeof s)) return E_INVALIDARG;
            HRESULT hr = pv_put_string(o, base, s);
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    if (base == VT_VARIANT) {
        if (depth >= PV_MAX_DEPTH) return E_INVALIDARG;
        size_t total = 0;
        if (!tt::checked_mul((size_t)n, sizeof(PROPVARIANT), &total)) return E_INVALIDARG;
        if (total && !tt_mem_readable(elems, total)) return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) {
            PROPVARIANT elem{};
            if (!tt_peek_copy(&elem, elems + (size_t)i * sizeof(PROPVARIANT), sizeof elem)) return E_INVALIDARG;
            HRESULT hr = pv_write(o, elem, depth + 1);
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    return DISP_E_BADVARTYPE_;
}

/* sources for pv_read: a guest memory range or an IStream */
struct MemSrc {
    const uint8_t *p;
    size_t rem;
    bool read(void *dst, size_t n)
    {
        if (n > rem) return false;
        if (n && !tt_peek_copy(dst, p, n)) return false;
        p += n;
        rem -= n;
        return true;
    }
    const uint8_t *cur() const { return p; }
    size_t remaining() const { return rem; }
};
struct StmSrc {
    IStream_ *s;
    bool read(void *p, size_t n) { return !n || stm_read(s, p, n) >= 0; }
};
template <class Src> HRESULT pv_read_chunked(Src &s, size_t cb, tt::TryBuf &out)
{
    out = tt::TryBuf();
    if (!cb) return S_OK;
    auto *tmp = new (std::nothrow) tt::TryBuf();
    if (!tmp) return E_OUTOFMEMORY;
    tt::UnwindUndo tmp_undo(tmp, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    uint8_t buf[2048];
    size_t rem = cb;
    HRESULT hr = S_OK;
    while (rem) {
        size_t take = rem < sizeof(buf) ? rem : sizeof(buf);
        if (!s.read(buf, take)) { hr = E_INVALIDDATA_; break; }
        if (!tmp->append(buf, take)) { hr = E_OUTOFMEMORY; break; }
        rem -= take;
    }
    if (hr >= 0) out.swap(*tmp);
    tmp_undo.end();
    delete tmp;
    return hr;
}

typedef WCHAR *(WINAPI *sysalloc_t)(const char *, UINT);   /* SysAllocStringByteLen */
template <class Src> HRESULT pv_get_string(Src &s, USHORT vt, void **out)
{
    *out = nullptr;
    uint32_t cb;
    if (!s.read(&cb, 4)) return E_INVALIDDATA_;
    if (cb == PV_NULL) return S_OK;
    if (vt == VT_BSTR) {
        tt::TryBuf raw;
        HRESULT rhr = pv_read_chunked(s, cb, raw);
        if (rhr < 0) return rhr;
        WCHAR *b = tt_SysAllocStringByteLen(raw.size() ? (const char *)raw.data() : "", cb);
        if (!b) return E_OUTOFMEMORY;
        *out = (void *)b;
        return S_OK;
    }
    size_t unit = vt == VT_LPWSTR ? 2 : 1;
    if (cb < unit || cb % unit) return E_INVALIDDATA_;
    tt::TryBuf raw;
    HRESULT rhr = pv_read_chunked(s, cb, raw);
    if (rhr < 0) return rhr;
    uint8_t *p = (uint8_t *)co_alloc(cb);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, raw.data(), cb);
    memset(p + cb - unit, 0, unit);   /* always terminated, whatever the record said */
    *out = p;
    return S_OK;
}

template <class Src> HRESULT pv_read(Src &s, PROPVARIANT *out, int depth)
{
    memset(out, 0, sizeof *out);
    uint16_t hdr[2];
    if (!s.read(hdr, sizeof hdr)) return E_INVALIDDATA_;
    USHORT vt = hdr[0], base = vt & VT_TYPEMASK;
    if ((vt & ~VT_TYPEMASK) != 0 && vt != (VT_VECTOR | base)) return E_INVALIDDATA_;
    tt::CallRefs refs;
    PROPVARIANT v = {};
    v.vt = vt;
    if (!(vt & VT_VECTOR)) {
        if (vt == VT_EMPTY || vt == VT_NULL) { *out = v; return S_OK; }
        if (vt == VT_CLSID) {
            GUID *g = (GUID *)co_alloc(sizeof(GUID));
            if (!g) return E_OUTOFMEMORY;
            refs.hold(g, co_free);
            if (!s.read(g, 16)) return E_INVALIDDATA_;
            refs.give(g);
            v.puuid = g;
            *out = v;
            return S_OK;
        }
        if (size_t n = pv_fixed_size(vt)) {
            if (!s.read(&v.ulVal, n)) return E_INVALIDDATA_;
            *out = v;
            return S_OK;
        }
        if (pv_is_string(vt)) {
            void *p;
            HRESULT hr = pv_get_string(s, vt, &p);
            if (hr < 0) return hr;
            v.pwszVal = (WCHAR *)p;
            *out = v;
            return S_OK;
        }
        if (vt == VT_BLOB) {
            uint32_t cb;
            if (!s.read(&cb, 4)) return E_INVALIDDATA_;
            tt::TryBuf raw;
            HRESULT rhr = pv_read_chunked(s, cb, raw);
            if (rhr < 0) return rhr;
            BYTE *p = (BYTE *)co_alloc(cb ? cb : 1);
            if (!p) return E_OUTOFMEMORY;
            if (cb) memcpy(p, raw.data(), cb);
            v.blob.cbSize = cb; v.blob.pBlobData = p;
            *out = v;
            return S_OK;
        }
        return E_INVALIDDATA_;
    }
    uint32_t n;
    if (!s.read(&n, 4)) return E_INVALIDDATA_;
    size_t es = base == VT_CLSID ? 16 : pv_fixed_size(base);
    if (pv_is_string(base)) es = sizeof(void *);
    else if (base == VT_VARIANT) es = sizeof(PROPVARIANT);
    if (!es || (base == VT_VARIANT && depth >= PV_MAX_DEPTH)) return E_INVALIDDATA_;
    size_t total = 0;
    if (!tt::checked_mul((size_t)n, es, &total)) return E_OUTOFMEMORY;
    if (!pv_is_string(base) && base != VT_VARIANT) {
        tt::TryBuf raw;
        HRESULT rhr = pv_read_chunked(s, total, raw);
        if (rhr < 0) return rhr;
        uint8_t *elems = (uint8_t *)tt_CoTaskMemAlloc(total ? total : 1);
        if (!elems) return E_OUTOFMEMORY;
        if (total) memcpy(elems, raw.data(), total);
        else elems[0] = 0;
        v.blob.pBlobData = elems;
        v.blob.cbSize = n;
        *out = v;
        return S_OK;
    }
    size_t cap = n < 64u ? (size_t)n : 64u;
    size_t alloc_sz = cap ? cap * es : 1;
    uint8_t *elems = (uint8_t *)tt_CoTaskMemAlloc(alloc_sz);
    if (!elems) return E_OUTOFMEMORY;
    memset(elems, 0, alloc_sz);
    auto *vp = new (std::nothrow) PROPVARIANT{};
    if (!vp) { co_free(elems); return E_OUTOFMEMORY; }
    vp->vt = vt;
    vp->blob.pBlobData = elems;
    refs.hold(vp, [](void *q) {
        auto *p = static_cast<PROPVARIANT *>(q);
        PROPVARIANT copy = *p;
        delete p;
        if (!tt_unwind_ending) prop_clear(&copy);
    });
    HRESULT hr = S_OK;
    for (uint32_t i = 0; i < n && hr >= 0; i++) {
        if ((size_t)i >= cap) {
            size_t ncap = cap <= (size_t)n - cap ? cap * 2 : (size_t)n;
            size_t nbytes = 0;
            if (!tt::checked_mul(ncap, es, &nbytes)) { hr = E_OUTOFMEMORY; break; }
            uint8_t *ne = (uint8_t *)tt_CoTaskMemRealloc(vp->blob.pBlobData, nbytes);
            if (!ne) { hr = E_OUTOFMEMORY; break; }
            memset(ne + cap * es, 0, (ncap - cap) * es);
            vp->blob.pBlobData = elems = ne;
            cap = ncap;
        }
        if (base == VT_VARIANT) hr = pv_read(s, (PROPVARIANT *)elems + i, depth + 1);
        else {
            void *p;
            hr = pv_get_string(s, base, &p);
            if (hr >= 0) memcpy(elems + (size_t)i * sizeof(void *), &p, sizeof p);
        }
        vp->blob.cbSize = hr >= 0 ? i + 1 : i;
    }
    if (hr < 0) return hr;
    refs.give(vp);
    *out = *vp;
    delete vp;
    return S_OK;
}
}   /* namespace */

/* PropVariantToStream(const PROPVARIANT *, IStream *) and PropVariantFromStream(IStream *, PROPVARIANT *):
 * undocumented; argument order as MFSerializeAttributesToStream's (value, stream) */
static WINAPI HRESULT tt_PropVariantToStream(const PROPVARIANT *pv, IStream_ *stm)
{
    if (!pv || !stm) return E_POINTER;
    PROPVARIANT snap{};
    if (!tt_peek_copy(&snap, pv, sizeof snap) || !tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG;
    tt::TryBuf bytes;
    PvOut o{ bytes };
    HRESULT hr = pv_write(o, snap, 0);
    return hr < 0 ? hr : stm_write(stm, bytes.data(), bytes.size());
}
static WINAPI HRESULT tt_PropVariantFromStream(IStream_ *stm, PROPVARIANT *pv)
{
    if (!pv || !stm) return E_POINTER;
    if (!tt_mem_writable(pv, sizeof *pv) || !tt_probe_com_iface(stm, 4, true)) return E_INVALIDARG;
    StmSrc src{ stm };
    PROPVARIANT v{};
    HRESULT hr = pv_read(src, &v, 0);
    if (hr < 0) { (void)tt_poke_zero(pv, sizeof *pv); return hr; }
    if (!tt_poke_copy(pv, &v, sizeof v)) { prop_clear(&v); return E_INVALIDARG; }
    return S_OK;
}

/* CopyPropVariant@12(dst, src, flags): PropVariantCopy's contract (dst is overwritten, not cleared) */
static WINAPI TT_NOSP HRESULT tt_CopyPropVariant(PROPVARIANT *dst, const PROPVARIANT *src, DWORD flags)
{
    (void)flags;
    if (!dst || !src) return E_POINTER;
    PROPVARIANT snap{}, out = {};
    if (!tt_peek_copy(&snap, src, sizeof snap) || !tt_mem_writable(dst, sizeof *dst)) return E_INVALIDARG;
    HRESULT hr = prop_copy(&out, &snap);
    if (hr >= 0 && !tt_poke_copy(dst, &out, sizeof out)) { prop_clear(&out); return E_INVALIDARG; }
    return hr;
}
/* CreatePropVariant@16(vt, cb, data, &out): initializes a PROPVARIANT from raw (vt, cb, data)
 * (or sets VT_EMPTY when vt == VT_EMPTY) */
static WINAPI HRESULT tt_CreatePropVariant(USHORT vt, DWORD cb, const BYTE *data, PROPVARIANT *out)
{
    if (!out) return E_POINTER;
    if (!tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    PROPVARIANT v = {};
    v.vt = vt;
    if (vt == VT_EMPTY || vt == VT_NULL) return tt_poke_copy(out, &v, sizeof v) ? S_OK : E_INVALIDARG;
    if (cb && (!data || !tt_mem_readable(data, cb))) return E_INVALIDARG;
    if (size_t n = pv_fixed_size(vt)) {
        if (cb < n || !tt_peek_copy(&v.ulVal, data, n)) return E_INVALIDARG;
        return tt_poke_copy(out, &v, sizeof v) ? S_OK : E_INVALIDARG;
    }
    if (vt == VT_CLSID) {
        if (cb < sizeof(GUID)) return E_INVALIDARG;
        v.puuid = (GUID *)co_alloc(sizeof(GUID));
        if (!v.puuid) return E_OUTOFMEMORY;
        if (!tt_peek_copy(v.puuid, data, sizeof(GUID))) { tt_CoTaskMemFree(v.puuid); return E_INVALIDARG; }
        if (!tt_poke_copy(out, &v, sizeof v)) { tt_CoTaskMemFree(v.puuid); return E_INVALIDARG; }
        return S_OK;
    }
    if (vt == VT_LPWSTR || vt == VT_LPSTR) {
        size_t unit = vt == VT_LPWSTR ? sizeof(WCHAR) : 1;
        if (cb % unit || cb > SIZE_MAX - unit) return E_INVALIDARG;
        size_t alloc = cb + unit;
        uint8_t *p = (uint8_t *)tt_CoTaskMemAlloc(alloc);
        if (!p) return E_OUTOFMEMORY;
        memset(p, 0, alloc);
        if (cb && !tt_peek_copy(p, data, cb)) { tt_CoTaskMemFree(p); return E_INVALIDARG; }
        v.pwszVal = (WCHAR *)p;
        if (!tt_poke_copy(out, &v, sizeof v)) { tt_CoTaskMemFree(p); return E_INVALIDARG; }
        return S_OK;
    }
    if (vt == VT_BLOB || vt == (VT_VECTOR | VT_UI1)) {
        BYTE *p = (BYTE *)co_alloc(cb ? cb : 1);
        if (!p) return E_OUTOFMEMORY;
        if (cb && !tt_peek_copy(p, data, cb)) { tt_CoTaskMemFree(p); return E_INVALIDARG; }
        v.blob.cbSize = cb;
        v.blob.pBlobData = p;
        if (!tt_poke_copy(out, &v, sizeof v)) { tt_CoTaskMemFree(p); return E_INVALIDARG; }
        return S_OK;
    }
    return DISP_E_BADVARTYPE_;
}
static WINAPI TT_NOSP HRESULT tt_DestroyPropVariant(PROPVARIANT *pv)
{
    if (!pv) return E_POINTER;
    PROPVARIANT snap{};
    if (!tt_mem_writable(pv, sizeof *pv) || !tt_peek_copy(&snap, pv, sizeof snap)) return E_INVALIDARG;
    prop_clear(&snap);
    return tt_poke_copy(pv, &snap, sizeof snap) ? S_OK : E_INVALIDARG;
}

/* ================================================================== media types, events, presentation descriptors */

/* MFSerializeMediaTypeToStream(type, stream) / MFDeserializeMediaTypeFromStream(stream, &type):
 * undocumented; the type's attribute store (major type included) as MFSerializeAttributesToStream writes it */
static WINAPI HRESULT tt_MFSerializeMediaTypeToStream(IMFMediaType_ *type, IStream_ *stm)
{
    if (!type || !stm) return E_POINTER;
    if (!tt_probe_com_iface(type, 32, true) || !tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG;
    if (!ser_attrs()) return E_FAIL;
    return ser_attrs()(type, 0, stm);
}
static WINAPI HRESULT tt_MFDeserializeMediaTypeFromStream(IStream_ *stm, IMFMediaType_ **out)
{
    if (!stm || !out) return E_POINTER;
    if (!tt_probe_com_iface(stm, 4, true) || !mfx_poke_ptr(out, (IMFMediaType_ *)nullptr)) return E_INVALIDARG;
    if (!deser_attrs()) return E_FAIL;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    hr = deser_attrs()(t, 0, stm);
    if (hr < 0) { t->Release(); return hr; }
    if (!mfx_poke_ptr(out, t)) { t->Release(); return E_INVALIDARG; }
    return S_OK;
}

namespace {
constexpr uint32_t EVENT_MAGIC = 0x45464D54u /* "TMFE" */, PD_MAGIC = 0x44504D54u /* "TMPD" */, SER_VERSION = 1;
/* event values MF attribute stores hold (IUnknown above all) travel as this private attribute */
TT_GUID(TT_MFX_EVENT_VALUE, 0x6f0c2a51, 0x3b7e, 0x4d2c, 0x9a, 0x61, 0x2e, 0x47, 0x8d, 0x15, 0xc3, 0x09);

bool attr_compatible(USHORT vt)
{
    return vt == VT_UI4 || vt == VT_UI8 || vt == VT_R8 || vt == VT_CLSID || vt == VT_LPWSTR ||
           vt == (VT_VECTOR | VT_UI1) || vt == VT_UNKNOWN;
}
}   /* namespace */

/* MFSerializeEvent(event, &cb, &data) / MFDeserializeEvent(cb, data, &event): undocumented; the pair
 * mirrors MFSerializePresentationDescriptor's. Blob: "TMFE", version, type, extended type, status, a
 * flag, the value as a PROPVARIANT record (flag 0) or as an attribute (flag 1: IUnknown and the other
 * attribute types), then the event's attributes as MFSerializeAttributesToStream writes them. */
static WINAPI HRESULT tt_MFSerializeEvent(IMFMediaEvent_ *ev, DWORD *cb, BYTE **data)
{
    if (!ev || !cb || !data) return E_POINTER;
    if (!tt_mem_writable(cb, sizeof *cb) || !tt_mem_writable(data, sizeof *data) || !tt_probe_com_iface(ev, 37, true)) return E_INVALIDARG;
    if (!mfx_poke_u32(cb, 0u) || !mfx_poke_ptr(data, (BYTE *)nullptr)) return E_INVALIDARG;
    if (!ser_attrs()) return E_FAIL;
    MediaEventType type = 0; GUID ext = {}; HRESULT status = S_OK;
    tt::CallRefs refs;
    auto *value = static_cast<PROPVARIANT *>(tt_heap_alloc(sizeof(PROPVARIANT), true));
    if (!value) return E_OUTOFMEMORY;
    refs.hold(value, [](void *q) { auto *p = static_cast<PROPVARIANT *>(q); prop_clear(p); tt_heap_free(p); });
    HRESULT hr;
    {
        tt::AppCall app;
        hr = ev->GetType(&type);
        if (hr >= 0) hr = ev->GetExtendedType(&ext);
        if (hr >= 0) hr = ev->GetStatus(&status);
        if (hr >= 0) hr = ev->GetValue(value);
    }
    if (hr < 0) return hr;
    IMFAttributes_ *attrs = nullptr;
    hr = tt_mf_create_attributes(&attrs);
    if (hr >= 0 && attrs) refs.hold(attrs, [](void *q) { static_cast<IMFAttributes_ *>(q)->Release(); });
    if (hr >= 0) { tt::AppCall app; hr = ev->CopyAllItems(attrs); }
    uint32_t as_attr = attr_compatible(value->vt) ? 1 : 0;
    if (hr >= 0 && as_attr) hr = attrs->SetItem(TT_MFX_EVENT_VALUE, *value);
    tt::TryBuf bytes;
    if (hr >= 0) {
        PvOut o{ bytes };
        uint32_t head[3] = { EVENT_MAGIC, SER_VERSION, type };
        if (!o.put(head, sizeof head) || !o.put(&ext, sizeof ext) || !o.put(&status, 4) || !o.u32(as_attr)) hr = E_OUTOFMEMORY;
        else if (!as_attr) hr = pv_write(o, *value, 0);
    }
    refs.undo(value);
    IStream_ *ms = nullptr;
    if (hr >= 0) hr = stm_from_bytes(bytes.data(), bytes.size(), &ms);
    if (hr >= 0 && ms) refs.hold(ms, [](void *q) { static_cast<IStream_ *>(q)->Release(); });
    if (hr >= 0) hr = ms->Seek(0, 2, nullptr);
    if (hr >= 0) hr = ser_attrs()(attrs, 0, ms);
    if (hr >= 0) hr = stm_contents(ms, bytes);
    return hr < 0 ? hr : hand_out(bytes, cb, data);
}
static WINAPI HRESULT tt_MFDeserializeEvent(DWORD cb, const BYTE *data, IMFMediaEvent_ **out)
{
    if (!data || !out) return E_POINTER;
    if (!mfx_poke_ptr(out, (IMFMediaEvent_ *)nullptr)) return E_INVALIDARG;
    if (!tt_mem_readable(data, cb)) return E_INVALIDARG;
    if (!deser_attrs()) return E_FAIL;
    MemSrc src{ data, cb };
    uint32_t head[3], as_attr;
    GUID ext; HRESULT status;
    if (!src.read(head, sizeof head) || head[0] != EVENT_MAGIC || head[1] != SER_VERSION ||
        !src.read(&ext, sizeof ext) || !src.read(&status, 4) || !src.read(&as_attr, 4) || as_attr > 1)
        return E_INVALIDDATA_;
    PROPVARIANT value = {};
    HRESULT hr = as_attr ? S_OK : pv_read(src, &value, 0);
    if (hr < 0) return hr;
    IMFAttributes_ *attrs = nullptr;
    IStream_ *ms = nullptr;
    hr = tt_mf_create_attributes(&attrs);
    if (hr >= 0) hr = stm_from_bytes(src.cur(), src.remaining(), &ms);
    if (hr >= 0) hr = deser_attrs()(attrs, 0, ms);
    if (ms) ms->Release();
    if (hr >= 0 && as_attr) {
        hr = attrs->GetItem(TT_MFX_EVENT_VALUE, &value);
        if (hr >= 0) attrs->DeleteItem(TT_MFX_EVENT_VALUE);
    }
    IMFMediaEvent_ *ev = nullptr;
    if (hr >= 0) hr = tt_mf_create_media_event(head[2], ext, status, &value, &ev);
    if (hr >= 0) hr = attrs->CopyAllItems(ev);
    prop_clear(&value);
    if (attrs) attrs->Release();
    if (hr < 0) { if (ev) ev->Release(); return hr; }
    if (!mfx_poke_ptr(out, ev)) { ev->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* MFSerializePresentationDescriptor (documented) / MFDeserializePresentationDescriptor(cb, data, &pd):
 * "TMPD", version, stream count, the descriptor's attributes, then per stream its identifier, selection,
 * attributes, media type count, current type index (-1: none) and each type's attributes; attribute
 * stores as MFSerializeAttributesToStream writes them. */
static WINAPI HRESULT tt_MFSerializePresentationDescriptor(IMFPresentationDescriptor_ *pd, DWORD *cb, BYTE **data)
{
    if (!pd || !cb || !data) return E_POINTER;
    if (!tt_mem_writable(cb, sizeof *cb) || !tt_mem_writable(data, sizeof *data) || !tt_probe_com_iface(pd, 35, true)) return E_INVALIDARG;
    if (!mfx_poke_u32(cb, 0u) || !mfx_poke_ptr(data, (BYTE *)nullptr)) return E_INVALIDARG;
    if (!ser_attrs()) return E_FAIL;
    DWORD n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = pd->GetStreamDescriptorCount(&n); }
    if (hr < 0) return hr;
    tt::CallRefs refs;
    auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
    IStream_ *ms = tt_create_memory_stream();
    if (!ms) return E_OUTOFMEMORY;
    hold_c(ms);
    hr = stm_put<uint32_t>(ms, PD_MAGIC);
    if (hr >= 0) hr = stm_put<uint32_t>(ms, SER_VERSION);
    if (hr >= 0) hr = stm_put<uint32_t>(ms, n);
    if (hr >= 0) hr = ser_attrs()(pd, 0, ms);
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        BOOL selected = FALSE;
        IMFStreamDescriptor_ *sd = nullptr;
        IMFMediaTypeHandler_ *h = nullptr;
        IMFMediaType_ *cur = nullptr;
        DWORD id = 0, ntypes = 0;
        { tt::AppCall app; hr = pd->GetStreamDescriptorByIndex(i, &selected, &sd); }
        if (hr < 0) sd = nullptr;
        else {
            if (sd) hold_c(sd);
            if (!sd || !tt_probe_com_iface(sd, 35, true)) hr = E_UNEXPECTED_;
        }
        if (hr >= 0) { tt::AppCall app; hr = sd->GetStreamIdentifier(&id); }
        if (hr >= 0) { tt::AppCall app; hr = sd->GetMediaTypeHandler(&h); }
        if (hr < 0) h = nullptr;
        else {
            if (h) hold_c(h);
            if (!h || !tt_probe_com_iface(h, 8, true)) hr = E_UNEXPECTED_;
        }
        if (hr >= 0) { tt::AppCall app; hr = h->GetMediaTypeCount(&ntypes); }
        if (hr >= 0) {
            HRESULT chr;
            { tt::AppCall app; chr = h->GetCurrentMediaType(&cur); }
            if (chr < 0 || !cur) cur = nullptr;
            else {
                hold_c(cur);
                if (!tt_probe_com_iface(cur, 36, true)) { refs.undo(cur); cur = nullptr; hr = E_UNEXPECTED_; }
            }
        }
        tt::BoxVec<IMFMediaType_ *> types;
        if (!types.v) hr = E_OUTOFMEMORY;
        int32_t cur_index = -1;
        for (DWORD t = 0; t < ntypes && hr >= 0; t++) {
            IMFMediaType_ *mt = nullptr;
            { tt::AppCall app; hr = h->GetMediaTypeByIndex(t, &mt); }
            if (hr >= 0 && mt) hold_c(mt);
            if (hr >= 0 && (!mt || !tt_probe_com_iface(mt, 32, true))) { if (mt) refs.undo(mt); hr = E_UNEXPECTED_; }
            if (hr < 0) break;
            if (!tt::try_vec_grow(*types.v, types.v->size() + 1u)) { hr = E_OUTOFMEMORY; break; }
            if (cur && mt == cur) cur_index = (int32_t)t;
            types.v->push_back(mt);
        }
        if (hr >= 0 && cur && cur_index < 0) {   /* match by attributes when GetCurrentMediaType returned a clone */
            for (size_t t = 0; t < types.v->size(); t++) {
                DWORD flags = 0;
                HRESULT ehr;
                { tt::AppCall app; ehr = cur->IsEqual((*types.v)[t], &flags); }
                if (ehr == S_OK) { cur_index = (int32_t)t; break; }
            }
        }
        if (hr >= 0 && cur && cur_index < 0) {   /* a current type outside the list goes last */
            if (!tt::try_vec_grow(*types.v, types.v->size() + 1u)) {
                hr = E_OUTOFMEMORY;
            } else if (tt::com_addref_safe(cur)) {
                hold_c(cur);
                types.v->push_back(cur);
                cur_index = (int32_t)types.v->size() - 1;
            }
        }
        if (hr >= 0) hr = stm_put<uint32_t>(ms, id);
        if (hr >= 0) hr = stm_put<uint32_t>(ms, selected ? 1 : 0);
        if (hr >= 0) hr = ser_attrs()(sd, 0, ms);
        if (hr >= 0) hr = stm_put<uint32_t>(ms, (uint32_t)types.v->size());
        if (hr >= 0) hr = stm_put<int32_t>(ms, cur_index);
        if (types.v) {
            for (IMFMediaType_ *mt : *types.v) if (hr >= 0) hr = ser_attrs()(mt, 0, ms);
            for (size_t t = types.v->size(); t--;) refs.undo((*types.v)[t]);
        }
        if (cur) refs.undo(cur);
        if (h) refs.undo(h);
        if (sd) refs.undo(sd);
    }
    tt::TryBuf bytes;
    if (hr >= 0) hr = stm_contents(ms, bytes);
    return hr < 0 ? hr : hand_out(bytes, cb, data);
}

namespace {
/* one serialized stream descriptor -> *sd (selected in *selected) */
HRESULT read_stream_descriptor(IStream_ *ms, IMFStreamDescriptor_ **sd, bool *selected)
{
    uint32_t id = 0, sel = 0, ntypes = 0;
    int32_t cur = -1;
    IMFAttributes_ *sd_attrs = nullptr;
    HRESULT hr = stm_get(ms, &id);
    if (hr >= 0) hr = stm_get(ms, &sel);
    if (hr >= 0 && sel > 1) hr = E_INVALIDDATA_;
    if (hr >= 0) hr = tt_mf_create_attributes(&sd_attrs);
    if (hr >= 0) hr = deser_attrs()(sd_attrs, 0, ms);
    if (hr >= 0) hr = stm_get(ms, &ntypes);
    if (hr >= 0) hr = stm_get(ms, &cur);
    if (hr >= 0 && (cur < -1 || (cur >= 0 && (uint32_t)cur >= ntypes))) hr = E_INVALIDDATA_;
    std::vector<IMFMediaType_ *> types;
    for (uint32_t t = 0; t < ntypes && hr >= 0; t++) {
        IMFMediaType_ *mt = nullptr;
        hr = tt_mf_create_media_type(&mt);
        if (hr < 0) break;
        if (!tt::try_vec_grow(types, types.size() + 1u)) { mt->Release(); hr = E_OUTOFMEMORY; break; }
        types.push_back(mt);
        hr = deser_attrs()(mt, 0, ms);
    }
    if (hr >= 0) hr = tt_mf_create_stream_descriptor(id, (DWORD)types.size(), types.data(), sd);
    if (hr >= 0) hr = sd_attrs->CopyAllItems(*sd);
    if (hr >= 0 && cur >= 0) {
        IMFMediaTypeHandler_ *h = nullptr;
        hr = (*sd)->GetMediaTypeHandler(&h);
        if (hr >= 0) { hr = h->SetCurrentMediaType(types[(size_t)cur]); h->Release(); }
    }
    if (hr < 0 && *sd) { (*sd)->Release(); *sd = nullptr; }
    for (IMFMediaType_ *mt : types) mt->Release();
    if (sd_attrs) sd_attrs->Release();
    *selected = sel != 0;
    return hr;
}
}   /* namespace */

static WINAPI HRESULT tt_MFDeserializePresentationDescriptor(DWORD cb, const BYTE *data, IMFPresentationDescriptor_ **out)
{
    if (!data || !out) return E_POINTER;
    if (!mfx_poke_ptr(out, (IMFPresentationDescriptor_ *)nullptr)) return E_INVALIDARG;
    if (!tt_mem_readable(data, cb)) return E_INVALIDARG;
    if (!deser_attrs()) return E_FAIL;
    IStream_ *ms = nullptr;
    HRESULT hr = stm_from_bytes(data, cb, &ms);
    if (hr < 0) return hr;
    uint32_t magic = 0, version = 0, n = 0;
    hr = stm_get(ms, &magic);
    if (hr >= 0) hr = stm_get(ms, &version);
    if (hr >= 0) hr = stm_get(ms, &n);
    if (hr >= 0 && (magic != PD_MAGIC || version != SER_VERSION)) hr = E_INVALIDDATA_;
    IMFAttributes_ *pd_attrs = nullptr;
    if (hr >= 0) hr = tt_mf_create_attributes(&pd_attrs);
    if (hr >= 0) hr = deser_attrs()(pd_attrs, 0, ms);
    std::vector<IMFStreamDescriptor_ *> sds;
    std::vector<uint8_t> selected;
    for (uint32_t i = 0; i < n && hr >= 0; i++) {
        IMFStreamDescriptor_ *sd = nullptr;
        bool sel = false;
        hr = read_stream_descriptor(ms, &sd, &sel);
        if (hr >= 0) {
            if (!tt::try_vec_grow(sds, sds.size() + 1u) || !tt::try_vec_grow(selected, selected.size() + 1u)) {
                sd->Release();
                hr = E_OUTOFMEMORY;
                break;
            }
            sds.push_back(sd);
            selected.push_back(sel ? 1u : 0u);
        }
    }
    ms->Release();
    IMFPresentationDescriptor_ *pd = nullptr;
    if (hr >= 0) hr = tt_mf_create_presentation_descriptor((DWORD)sds.size(), sds.data(), &pd);
    if (hr >= 0) hr = pd_attrs->CopyAllItems(pd);
    for (size_t i = 0; i < selected.size() && hr >= 0; i++)
        hr = selected[i] ? pd->SelectStream((DWORD)i) : pd->DeselectStream((DWORD)i);
    for (IMFStreamDescriptor_ *sd : sds) sd->Release();
    if (pd_attrs) pd_attrs->Release();
    if (hr < 0) { if (pd) pd->Release(); return hr; }
    if (!mfx_poke_ptr(out, pd)) { pd->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* ================================================================== format helpers */

namespace {
#pragma pack(push, 1)
struct WAVEFORMATEX_mfx { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE_mfx { WAVEFORMATEX_mfx Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_mfx) == 18 && sizeof(WAVEFORMATEXTENSIBLE_mfx) == 40, "WAVEFORMATEX layouts");
constexpr WORD WAVE_FORMAT_PCM_ = 1, WAVE_FORMAT_IEEE_FLOAT_ = 3, WAVE_FORMAT_EXTENSIBLE_ = 0xFFFE;
/* {xxxxxxxx-0000-0010-8000-00AA00389B71}: FOURCC/format-tag subtypes share this tail */
const GUID subtype_base = { 0, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
bool is_base_subtype(const GUID &g) { return !memcmp(&g.d2, &subtype_base.d2, sizeof(GUID) - 4); }
GUID base_subtype(DWORD code) { GUID g = subtype_base; g.d1 = code; return g; }

/* DirectShow's RGB subtypes, which do not follow the FOURCC pattern MF uses for D3DFORMATs */
struct AmRgb { DWORD d3d; GUID am; };
const AmRgb am_rgb[] = {
    { 20 /* D3DFMT_R8G8B8 */,   { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } } },   /* RGB24 */
    { 22 /* D3DFMT_X8R8G8B8 */, { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } } },   /* RGB32 */
    { 21 /* D3DFMT_A8R8G8B8 */, { 0x773c9ac0, 0x3274, 0x11d0, { 0xb7, 0x24, 0x00, 0xaa, 0x00, 0x6c, 0x1a, 0x01 } } },   /* ARGB32 */
    { 23 /* D3DFMT_R5G6B5 */,   { 0xe436eb7b, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } } },   /* RGB565 */
    { 24 /* D3DFMT_X1R5G5B5 */, { 0xe436eb7c, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } } },   /* RGB555 */
    { 41 /* D3DFMT_P8 */,       { 0xe436eb7a, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } } },   /* RGB8 */
};

bool pcm_consistent(const WAVEFORMATEX_mfx &w, WORD container_bits, bool is_float)
{
    if (is_float ? (container_bits != 32 && container_bits != 64)
                 : (container_bits != 8 && container_bits != 16 && container_bits != 24 && container_bits != 32))
        return false;
    uint64_t align = (uint64_t)w.nChannels * container_bits / 8;
    return w.nBlockAlign == align && (uint64_t)w.nAvgBytesPerSec == (uint64_t)w.nSamplesPerSec * align;
}
}   /* namespace */

/* FormatTagFromWfx@4(wfx): undocumented; the format tag, for WAVE_FORMAT_EXTENSIBLE the tag its SubFormat
 * stands for (WAVE_FORMAT_EXTENSIBLE itself for a non-tag SubFormat); 0 (WAVE_FORMAT_UNKNOWN) for NULL */
static WINAPI TT_NOSP DWORD tt_FormatTagFromWfx(const WAVEFORMATEX_mfx *wfx)
{
    if (!wfx || !tt_mem_readable(wfx, 16)) return 0;   /* PCMWAVEFORMAT is 16 bytes */
    WORD tag = 0;
    if (!tt_peek_copy(&tag, wfx, 2)) return 0;
    if (tag != WAVE_FORMAT_EXTENSIBLE_) return tag;
    WAVEFORMATEX_mfx w{};
    if (!tt_peek_copy(&w, wfx, sizeof w)) return tag;
    if (w.cbSize < 22) return tag;
    WAVEFORMATEXTENSIBLE_mfx x{};
    if (!tt_peek_copy(&x, wfx, sizeof x)) return tag;
    return is_base_subtype(x.SubFormat) && x.SubFormat.d1 <= 0xFFFF ? x.SubFormat.d1 : tag;
}
/* ValidateWaveFormat@4(wfx): undocumented; S_OK for a self-consistent format (a 16-byte PCMWAVEFORMAT for
 * PCM, or 18 + cbSize readable bytes otherwise), MF_E_INVALIDMEDIATYPE for inconsistent fields */
static WINAPI TT_NOSP HRESULT tt_ValidateWaveFormat(const WAVEFORMATEX_mfx *wfx)
{
    if (!wfx) return E_POINTER;
    WAVEFORMATEX_mfx w = {};
    if (!tt_peek_copy(&w, wfx, 16)) return E_INVALIDARG;
    if (w.wFormatTag != WAVE_FORMAT_PCM_) {
        if (!tt_peek_copy(&w, wfx, sizeof w)) return E_INVALIDARG;
        if (w.cbSize && !tt_mem_readable((const uint8_t *)wfx + sizeof w, w.cbSize)) return E_INVALIDARG;
    }
    if (!w.nChannels || !w.nSamplesPerSec || !w.nBlockAlign) return MF_E_INVALIDMEDIATYPE;
    if (w.wFormatTag == WAVE_FORMAT_PCM_ || w.wFormatTag == WAVE_FORMAT_IEEE_FLOAT_)
        return pcm_consistent(w, w.wBitsPerSample, w.wFormatTag == WAVE_FORMAT_IEEE_FLOAT_) ? S_OK : MF_E_INVALIDMEDIATYPE;
    if (w.wFormatTag == WAVE_FORMAT_EXTENSIBLE_) {
        WAVEFORMATEXTENSIBLE_mfx x{};
        if (w.cbSize < 22 || !tt_peek_copy(&x, wfx, sizeof x)) return E_INVALIDARG;
        if (x.wValidBitsPerSample > w.wBitsPerSample) return MF_E_INVALIDMEDIATYPE;
        if (is_base_subtype(x.SubFormat) && (x.SubFormat.d1 == WAVE_FORMAT_PCM_ || x.SubFormat.d1 == WAVE_FORMAT_IEEE_FLOAT_))
            return pcm_consistent(w, w.wBitsPerSample, x.SubFormat.d1 == WAVE_FORMAT_IEEE_FLOAT_) ? S_OK : MF_E_INVALIDMEDIATYPE;
    }
    return S_OK;   /* compressed formats: only the generic fields are checked */
}

/* GetD3DFormatFromMFSubtype(subtype): undocumented; the D3DFORMAT/FOURCC an MF video subtype carries
 * (DirectShow's RGB subtypes mapped too), 0 (D3DFMT_UNKNOWN) otherwise */
static WINAPI TT_NOSP DWORD tt_GetD3DFormatFromMFSubtype(const GUID *subtype)
{
    GUID g{};
    if (!subtype || !tt_peek_copy(&g, subtype, sizeof g)) return 0;
    if (is_base_subtype(g)) return g.d1;
    for (const AmRgb &e : am_rgb) if (guid_eq(e.am, g)) return e.d3d;
    return 0;
}
/* GetAMSubtypeFromD3DFormat(format, &subtype): undocumented; the DirectShow subtype of a D3DFORMAT
 * (MEDIASUBTYPE_RGB32 & co. for the RGB formats, the FOURCC pattern for FOURCC formats) */
static WINAPI TT_NOSP HRESULT tt_GetAMSubtypeFromD3DFormat(DWORD format, GUID *subtype)
{
    if (!subtype) return E_POINTER;
    if (!tt_mem_writable(subtype, sizeof *subtype)) return E_INVALIDARG;
    for (const AmRgb &e : am_rgb) if (e.d3d == format) return tt_poke_copy(subtype, &e.am, sizeof(GUID)) ? S_OK : E_INVALIDARG;
    if (format <= 0xFF) { (void)tt_poke_zero(subtype, sizeof *subtype); return MF_E_INVALIDMEDIATYPE; }   /* a non-RGB D3DFMT number */
    GUID g = base_subtype(format);
    return tt_poke_copy(subtype, &g, sizeof g) ? S_OK : E_INVALIDARG;
}

/* MFGetMFTMerit (documented): Titania verifies no trusted-merit certificates, so the merit is what the
 * MFT's attributes declare (MFT_CODEC_MERIT_Attribute), 0 without one */
TT_GUID(MFT_CODEC_MERIT_Attribute_mfx, 0x88a7cb15, 0x7b07, 0x4a34, 0x91, 0x28, 0xe6, 0x4c, 0x67, 0x03, 0xc4, 0xd3);
static WINAPI HRESULT tt_MFGetMFTMerit(tt::IUnknown *mft, UINT cb_verifier, const BYTE *verifier, DWORD *merit)
{
    (void)verifier; (void)cb_verifier;
    if (!mft || !merit) return E_POINTER;
    if (!tt::com_poke_u32_ms(merit, 0u)) return E_INVALIDARG;
    if (!tt_probe_com_iface(mft, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IMFTransform_ *t = nullptr;
    HRESULT qhr = with_sg(IID_IMFTransform, [&](const GUID &g) { tt::AppCall app; return mft->QueryInterface(g, (void **)&t); });
    if (qhr < 0 || !t) return S_OK;
    refs.hold(t, [](void *q) { tt::com_release_safe(static_cast<IMFTransform_ *>(q)); });
    if (tt_probe_com_iface(t, 10, true)) {
        IMFAttributes_ *a = nullptr;
        HRESULT ahr;
        { tt::AppCall app; ahr = t->GetAttributes(&a); }
        if (ahr >= 0 && a) {
            refs.hold(a, [](void *q) { tt::com_release_safe(static_cast<IMFAttributes_ *>(q)); });
            if (tt_probe_com_iface(a, 8, true)) {
                UINT m = 0;
                HRESULT uhr = with_sg(MFT_CODEC_MERIT_Attribute_mfx, [&](const GUID &g) { tt::AppCall app; return a->GetUINT32(g, &m); });
                if (uhr >= 0 && !tt::com_poke_u32_ms(merit, m)) return E_INVALIDARG;
            }
        }
    }
    return S_OK;
}

/* MFAppendCollection(dest, src): undocumented; adds src's elements (references) to dest in order */
static WINAPI TT_NOSP HRESULT tt_MFAppendCollection(IMFCollection_ *dst, IMFCollection_ *src)
{
    if (!dst || !src) return E_POINTER;
    if (!tt_probe_com_iface(dst, 6, true) || !tt_probe_com_iface(src, 5, true)) return E_INVALIDARG;
    DWORD n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = src->GetElementCount(&n); }
    tt::CallRefs refs;
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        tt::IUnknown *e = nullptr;
        { tt::AppCall app; hr = src->GetElement(i, &e); }
        if (hr == E_UNEXPECTED_) { e = nullptr; hr = S_OK; }   /* an empty slot stays empty */
        else if (hr < 0) e = nullptr;
        if (e) refs.hold(e, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
        if (hr >= 0) { tt::AppCall app; hr = dst->AddElement(e); }
        if (e) refs.undo(e);
    }
    return hr;
}

/* ================================================================== platform helpers */

namespace {
bool fill_random(void *buf, size_t n)
{
    return tt_getrandom_full(buf, n);
}
}   /* namespace */

/* MFCreateGuid(&guid): undocumented (Wine classifies it as HRESULT); a random (version 4) GUID */
static WINAPI HRESULT tt_MFCreateGuid(GUID *out)
{
    if (!out) return E_POINTER;
    if (!tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    GUID g;
    if (!fill_random(&g, sizeof g)) return E_FAIL;
    g.d3 = (WORD)((g.d3 & 0x0FFF) | 0x4000);
    g.d4[0] = (BYTE)((g.d4[0] & 0x3F) | 0x80);
    return tt_poke_copy(out, &g, sizeof g) ? S_OK : E_INVALIDARG;
}
/* MFGetRandomNumber(buf, cb): undocumented; cryptographic random bytes (getrandom) */
static WINAPI HRESULT tt_MFGetRandomNumber(BYTE *buf, DWORD cb)
{
    if (!cb) return S_OK;
    if (!buf) return E_POINTER;
    if (!tt_mem_writable(buf, cb)) return E_INVALIDARG;
    return fill_random(buf, cb) ? S_OK : E_FAIL;
}

/* MFCreateMemoryStream@16(data or NULL, cb, flags, &stream): undocumented; an IStream over a copy of
 * `data`, positioned at 0 */
static WINAPI HRESULT tt_MFCreateMemoryStream(const BYTE *data, DWORD cb, DWORD flags, IStream_ **out)
{
    (void)flags;
    if (!out) return E_POINTER;
    if (!mfx_poke_ptr(out, (IStream_ *)nullptr)) return E_INVALIDARG;
    if (cb && (!data || !tt_mem_readable(data, cb))) return E_INVALIDARG;
    return stm_from_bytes(data, cb, out);
}

/* MFCreateURLFromPath(path, &url): undocumented; the inverse of MFCreatePathFromURL ("file:///C:/a%20b.mp4"),
 * CoTaskMemAlloc'd */
static WINAPI HRESULT tt_MFCreateURLFromPath(const WCHAR *path, WCHAR **url)
{
    if (!path || !url) return E_POINTER;
    if (!mfx_poke_ptr(url, (WCHAR *)nullptr)) return E_INVALIDARG;
    std::u16string psnap;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, psnap, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    size_t len = psnap.size();
    typedef HRESULT (WINAPI *ucfp_t)(const WCHAR *, WCHAR *, DWORD *, DWORD);
    const ucfp_t ucfp = (ucfp_t)tt_mfx_fn("shlwapi", "UrlCreateFromPathW");
    if (!ucfp) return E_FAIL;
    size_t init_n = 0;
    if (!tt::checked_mul(len, (size_t)3u, &init_n) || !tt::checked_add(init_n, (size_t)16u, &init_n))
        return E_OUTOFMEMORY;
    if constexpr (sizeof(size_t) > 4) {
        if (init_n > (size_t)UINT32_MAX) return E_OUTOFMEMORY;
    }
    std::vector<WCHAR> buf;
    if (!tt::try_vec_grow(buf, init_n)) return E_OUTOFMEMORY;
    buf.resize(init_n);
    DWORD cch = (DWORD)buf.size();
    HRESULT hr = ucfp((const WCHAR *)psnap.c_str(), buf.data(), &cch, 0);
    if (hr == E_POINTER && (size_t)cch >= buf.size()) {
        size_t need = 0;
        if (!tt::checked_add((size_t)cch, (size_t)1, &need)) return E_OUTOFMEMORY;
        if constexpr (sizeof(size_t) > 4) {
            if (need > (size_t)UINT32_MAX) return E_OUTOFMEMORY;
        }
        if (!tt::try_vec_grow(buf, need))
            return E_OUTOFMEMORY;
        buf.resize(need);
        cch = (DWORD)buf.size();
        hr = ucfp((const WCHAR *)psnap.c_str(), buf.data(), &cch, 0);
    }
    if (hr < 0) return hr;
    if (cch >= buf.size()) return E_FAIL;
    buf[cch] = 0;
    WCHAR *u = tt_co_wcsdup(buf.data());
    if (!u) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(url, &u, sizeof u)) { co_free(u); return E_POINTER; }
    return S_OK;
}

/* platform identity: undocumented; MF version 2.0 (MF_VERSION 0x00020070) on a little-endian x86 */
static WINAPI DWORD tt_MFGetPlatform(void) { return 0x0002; /* MF_SDK_VERSION */ }
static WINAPI DWORD tt_MFGetPlatformVersion(void) { return 0x00020070; /* MF_VERSION */ }
static WINAPI BOOL tt_MFPlatformBigEndian(void) { return FALSE; }
static WINAPI BOOL tt_MFPlatformLittleEndian(void) { return TRUE; }
/* feature switches (MFIsFeatureEnabled(feature)): queries active Media Foundation staged feature bitmask */
static DWORD g_mf_enabled_features = 0;
static __thread DWORD tls_mf_active_queue = 0;
static WINAPI BOOL tt_MFIsFeatureEnabled(DWORD feature)
{
    if (feature >= 32u) return FALSE;
    DWORD mask = __atomic_load_n(&g_mf_enabled_features, __ATOMIC_ACQUIRE);
    return ((mask >> feature) & 1u) ? TRUE : FALSE;
}
/* MFIsQueueThread(queue): true when the current thread is executing on the specified MF workqueue */
static WINAPI BOOL tt_MFIsQueueThread(DWORD queue)
{
    if (queue == 0) return FALSE;
    return tls_mf_active_queue == queue ? TRUE : FALSE;
}
/* MFBlockThread/MFUnblockThread: a queue thread announcing a long wait; the pool grows by itself */
static WINAPI HRESULT tt_MFBlockThread(void) { return S_OK; }
static WINAPI HRESULT tt_MFUnblockThread(void) { return S_OK; }
/* MFGetPrivateWorkqueues(&count): the number of private queues MF itself keeps (none) */
static WINAPI HRESULT tt_MFGetPrivateWorkqueues(DWORD *count)
{
    if (!count) return E_POINTER;
    return tt::com_poke_u32_ms(count, 0u) ? S_OK : E_INVALIDARG;
}

/* MF's I/O completion port (MFGetIoPortHandle) and MFJoinIoPort(handle) associating a handle with it */
namespace {
static HANDLE g_mf_io_port = nullptr;
static WINAPI __attribute__((noinline, cold)) HANDLE io_port_init_cold()
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt::SysvScopedLock l(mu);
    HANDLE p = __atomic_load_n(&g_mf_io_port, __ATOMIC_RELAXED);
    if (p) return p;
    typedef HANDLE (WINAPI *ciocp_t)(HANDLE, HANDLE, ULONG_PTR, DWORD);
    const ciocp_t ciocp = (ciocp_t)tt_mfx_fn("kernel32", "CreateIoCompletionPort");
    p = ciocp ? ciocp((HANDLE)(intptr_t)-1, nullptr, 0, 0) : nullptr;
    if (p) __atomic_store_n(&g_mf_io_port, p, __ATOMIC_RELEASE);
    return p;
}
HANDLE io_port()
{
    HANDLE p = __atomic_load_n(&g_mf_io_port, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : io_port_init_cold();
}
}
static WINAPI __attribute__((no_stack_protector)) HANDLE tt_MFGetIoPortHandle(void) { return io_port(); }
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_MFJoinIoPort(HANDLE h)
{
    typedef HANDLE (WINAPI *ciocp_t)(HANDLE, HANDLE, ULONG_PTR, DWORD);
    typedef DWORD (WINAPI *gle_t)(void);
    const ciocp_t ciocp = (ciocp_t)tt_mfx_fn("kernel32", "CreateIoCompletionPort");
    const gle_t gle = (gle_t)tt_mfx_fn("kernel32", "GetLastError");
    if (!h || h == (HANDLE)(intptr_t)-1) return E_INVALIDARG;
    HANDLE port = io_port();
    if (!port || !ciocp) return E_FAIL;
    if (ciocp(h, port, 0, 0)) return S_OK;
    DWORD e = gle ? gle() : 0;
    return e ? hresult_from_win32(e) : E_FAIL;
}

/* MFCreateSystemUnderlyingClock(&clock): undocumented; the system clock (the system time source's IMFClock) */
static WINAPI TT_NOSP HRESULT tt_MFCreateSystemUnderlyingClock(IMFClock_ **out)
{
    if (!out) return E_POINTER;
    if (!mfx_poke_ptr(out, (IMFClock_ *)nullptr)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *ts_t)(IMFPresentationTimeSource_ **);
    const ts_t create_ts = (ts_t)tt_mfx_fn("mfplat", "MFCreateSystemTimeSource");
    if (!create_ts) return E_FAIL;
    IMFPresentationTimeSource_ *ts = nullptr;
    HRESULT hr = create_ts(&ts);
    if (hr < 0) return hr;
    IMFClock_ *clk = nullptr;
    hr = ts->QueryInterface(IID_IMFClock, (void **)&clk);
    ts->Release();
    if (hr < 0) return hr;
    if (!mfx_poke_ptr(out, clk)) { if (clk) clk->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* MFStreamDescriptorProtectMediaType@8(sd, protect): undocumented; sets MF_SD_PROTECTED */
static WINAPI HRESULT tt_MFStreamDescriptorProtectMediaType(IMFStreamDescriptor_ *sd, BOOL protect)
{
    if (!sd) return E_POINTER;
    if (!tt_probe_com_iface(sd, 22, true)) return E_INVALIDARG;
    return with_sg(MF_SD_PROTECTED, [&](const GUID &g) { tt::AppCall app; return sd->SetUINT32(g, protect ? 1u : 0u); });
}

/* error tracing (MFRecordError@4, MFTraceError@20, MFTraceFuncEnter@16): traced with TITANIA_DEBUG; the
 * error comes back unchanged (WINAPI cold helpers keep fast path at 0 XMM spills and 0 stack canary) */
static WINAPI __attribute__((noinline, cold)) void mf_record_error_cold(HRESULT hr)
{
    tt_log("mfplat: MFRecordError %#x\n", (unsigned)hr);
}
static WINAPI HRESULT tt_MFRecordError(HRESULT hr)
{
    if (__builtin_expect(tt_debug >= 2, 0)) mf_record_error_cold(hr);
    return hr;
}
static WINAPI __attribute__((noinline, cold)) void mf_trace_error_cold(HRESULT hr, const char *file, DWORD line, const char *func)
{
    std::string sf, sfn;
    bool okf = file && tt_peek_guest_astr(file, sf);
    bool okfn = func && tt_peek_guest_astr(func, sfn);
    tt_log("mfplat: MFTraceError %#x at %s:%u (%s)\n", (unsigned)hr, okf ? sf.c_str() : "?",
           (unsigned)line, okfn ? sfn.c_str() : "?");
}
static WINAPI HRESULT tt_MFTraceError(HRESULT hr, const char *file, DWORD line, const char *func, DWORD flags)
{
    (void)flags;
    if (__builtin_expect(tt_debug, 0)) mf_trace_error_cold(hr, file, line, func);
    return hr;
}
static WINAPI __attribute__((noinline, cold)) void mf_trace_func_enter_cold(const char *function)
{
    std::string sf;
    bool ok = function && tt_peek_guest_astr(function, sf);
    tt_log("mfplat: MFTraceFuncEnter %s\n", ok ? sf.c_str() : "?");
}
static WINAPI void tt_MFTraceFuncEnter(const char *function, const void *obj, DWORD flags, DWORD reserved)
{
    (void)obj; (void)flags; (void)reserved;
    if (__builtin_expect(tt_debug, 0)) mf_trace_func_enter_cold(function);
}

/* ================================================================== configuration (registry) */

namespace {
typedef void *HKEY_mfx;
const HKEY_mfx HKCU_ = (HKEY_mfx)(ULONG_PTR)0x80000001u, HKLM_ = (HKEY_mfx)(ULONG_PTR)0x80000002u;
const WCHAR *const mf_key = (const WCHAR *)u"Software\\Microsoft\\Windows Media Foundation";
const WCHAR *const mf_policy_key = (const WCHAR *)u"Software\\Policies\\Microsoft\\Windows Media Foundation";
typedef LONG (WINAPI *rgv_t)(HKEY_mfx, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
rgv_t reg_get_value() { return (rgv_t)tt_mfx_fn("advapi32", "RegGetValueW"); }
constexpr DWORD RRF_RT_REG_SZ_ = 0x2, RRF_RT_REG_DWORD_ = 0x10, RRF_RT_ANY_ = 0xFFFF;

bool peek_name(const WCHAR *name, std::u16string *out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out->clear();
    if (!name) return false;
    return tt_peek_guest_wstr(name, *out, false, oom);
}

bool build_config_key(const WCHAR *base, const WCHAR *subkey, std::u16string *out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out->clear();
    std::u16string sub;
    if (subkey && !tt_peek_guest_wstr(subkey, sub, false, oom)) return false;
    size_t base_n = std::char_traits<char16_t>::length((const char16_t *)base);
    size_t need = base_n;
    if (!sub.empty()) {
        if (!tt::checked_add(need, (size_t)1u, &need) || !tt::checked_add(need, sub.size(), &need)) {
            if (oom) *oom = true;
            return false;
        }
    }
    if (!tt::try_str_reserve(*out, need)) {
        if (oom) *oom = true;
        return false;
    }
    out->assign((const char16_t *)base, base_n);
    if (!sub.empty()) {
        out->push_back(u'\\');
        out->append(sub);
    }
    return true;
}
}   /* namespace */

/* MFGetConfigurationDWORD@12(subkey, name, &value) / MFGetConfigurationString@16(subkey, name, buf, &cch) /
 * MFGetConfigurationPolicy@16(subkey, name, buf, &cb) / MFGetConfigurationStore@16(subkey, name, flags, &store):
 * undocumented; values under HKCU then HKLM "Software\Microsoft\Windows Media Foundation[\subkey]"
 * (policies: HKLM then HKCU "Software\Policies\...") */
static WINAPI HRESULT tt_MFGetConfigurationDWORD(const WCHAR *subkey, const WCHAR *name, DWORD *value)
{
    if (!name || !value) return E_POINTER;
    std::u16string key, wname;
    bool oom = false;
    if (!build_config_key(mf_key, subkey, &key, &oom) || !peek_name(name, &wname, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!tt_mem_writable(value, sizeof *value)) return E_INVALIDARG;
    if (!reg_get_value()) return E_FAIL;
    LONG r = 2 /* ERROR_FILE_NOT_FOUND */;
    for (HKEY_mfx root : { HKCU_, HKLM_ }) {
        DWORD v = 0, cb = sizeof v;
        r = reg_get_value()(root, (const WCHAR *)key.c_str(), (const WCHAR *)wname.c_str(), RRF_RT_REG_DWORD_, nullptr, &v, &cb);
        if (!r) return tt::com_poke_u32_ms(value, v) ? S_OK : E_INVALIDARG;
    }
    return hresult_from_win32((DWORD)r);
}
static WINAPI HRESULT tt_MFGetConfigurationPolicy(const WCHAR *subkey, const WCHAR *name, BYTE *buf, DWORD *cb)
{
    if (!name || !cb) return E_POINTER;
    std::u16string key, wname;
    bool oom = false;
    if (!build_config_key(mf_policy_key, subkey, &key, &oom) || !peek_name(name, &wname, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_mem_writable(cb, sizeof *cb) || !tt_peek_copy(&cap, cb, sizeof cap)) return E_INVALIDARG;
    if (buf && cap && !tt_mem_writable(buf, cap)) return E_INVALIDARG;
    if (!reg_get_value()) return E_FAIL;
    LONG r = 2;
    for (HKEY_mfx root : { HKLM_, HKCU_ }) {
        DWORD need = 0;
        r = reg_get_value()(root, (const WCHAR *)key.c_str(), (const WCHAR *)wname.c_str(), RRF_RT_ANY_, nullptr, nullptr, &need);
        if (r) continue;
        if (!buf || cap < need) return tt::com_poke_u32_ms(cb, need) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
        tt::TryBuf tmp;
        if (cap && !tmp.resize(cap)) return E_OUTOFMEMORY;
        DWORD got = cap;
        r = reg_get_value()(root, (const WCHAR *)key.c_str(), (const WCHAR *)wname.c_str(), RRF_RT_ANY_, nullptr, tmp.data(), &got);
        if (r == ERROR_MORE_DATA) return tt::com_poke_u32_ms(cb, got) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
        if (r) return hresult_from_win32((DWORD)r);
        if (got && !tt_poke_copy(buf, tmp.data(), got)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(cb, got) ? S_OK : E_INVALIDARG;
    }
    return hresult_from_win32((DWORD)r);
}
static WINAPI HRESULT tt_MFGetConfigurationString(const WCHAR *subkey, const WCHAR *name, WCHAR *buf, DWORD *cch)
{
    if (!name || !cch) return E_POINTER;
    std::u16string key, wname;
    bool oom = false;
    if (!build_config_key(mf_key, subkey, &key, &oom) || !peek_name(name, &wname, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_mem_writable(cch, sizeof *cch) || !tt_peek_copy(&cap, cch, sizeof cap)) return E_INVALIDARG;
    if (cap > UINT32_MAX / sizeof(WCHAR) || (buf && cap && !tt_mem_writable(buf, (size_t)cap * sizeof(WCHAR)))) return E_INVALIDARG;
    if (!reg_get_value()) return E_FAIL;
    LONG r = 2;
    for (HKEY_mfx root : { HKCU_, HKLM_ }) {
        DWORD cb = 0;
        r = reg_get_value()(root, (const WCHAR *)key.c_str(), (const WCHAR *)wname.c_str(), RRF_RT_REG_SZ_, nullptr, nullptr, &cb);
        if (r) continue;
        DWORD need = cb / sizeof(WCHAR);   /* includes the NUL */
        if (!buf || cap < need) return tt::com_poke_u32_ms(cch, need) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
        std::vector<WCHAR> tmp;
        if (cap && !tt::try_vec_grow(tmp, cap)) return E_OUTOFMEMORY;
        tmp.resize(cap);
        cb = cap * (DWORD)sizeof(WCHAR);
        r = reg_get_value()(root, (const WCHAR *)key.c_str(), (const WCHAR *)wname.c_str(), RRF_RT_REG_SZ_, nullptr, tmp.data(), &cb);
        if (r == ERROR_MORE_DATA) return tt::com_poke_u32_ms(cch, cb / (DWORD)sizeof(WCHAR)) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
        if (r) return hresult_from_win32((DWORD)r);
        if (cb && !tt_poke_copy(buf, tmp.data(), cb)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(cch, cb / (DWORD)sizeof(WCHAR)) ? S_OK : E_INVALIDARG;
    }
    return hresult_from_win32((DWORD)r);
}
/* MFGetConfigurationStore@16(subkey, name, flags, &store): undocumented; an in-memory property store */
static WINAPI HRESULT tt_MFGetConfigurationStore(const WCHAR *subkey, const WCHAR *name, DWORD flags, IPropertyStore_mfx **out)
{
    (void)flags;
    if (!out) return E_POINTER;
    if (!mfx_poke_ptr(out, (IPropertyStore_mfx *)nullptr)) return E_INVALIDARG;
    std::u16string key, wname;
    bool oom = false;
    if (!build_config_key(mf_key, subkey, &key, &oom) || (name && !peek_name(name, &wname, &oom))) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    IPropertyStore_mfx *ps = nullptr;
    HRESULT hr = tt_mfx_create_property_store(&ps);
    if (hr < 0) return hr;
    if (!mfx_poke_ptr(out, ps)) { if (ps) ps->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* ================================================================== network helpers (Windows sockaddr layouts) */

namespace {
constexpr USHORT AF_INET_W = 2, AF_INET6_W = 23;
typedef UINT_PTR SOCKET_mfx;
constexpr SOCKET_mfx INVALID_SOCKET_ = ~(SOCKET_mfx)0;
#pragma pack(push, 1)
struct SOCKADDR_IN_mfx { USHORT family; USHORT port; uint8_t addr[4]; uint8_t zero[8]; };
struct SOCKADDR_IN6_mfx { USHORT family; USHORT port; ULONG flowinfo; uint8_t addr[16]; ULONG scope_id; };
#pragma pack(pop)
static_assert(sizeof(SOCKADDR_IN_mfx) == 16 && sizeof(SOCKADDR_IN6_mfx) == 28, "sockaddr layouts");
struct ADDRINFOW_mfx { int ai_flags, ai_family, ai_socktype, ai_protocol; SIZE_T ai_addrlen; WCHAR *ai_canonname; void *ai_addr; ADDRINFOW_mfx *ai_next; };

struct Ws2 {
    int (WINAPI *WSAStartup)(WORD, void *);
    SOCKET_mfx (WINAPI *WSASocketW)(int, int, int, void *, DWORD, DWORD);
    int (WINAPI *bind)(SOCKET_mfx, const void *, int);
    int (WINAPI *listen)(SOCKET_mfx, int);
    int (WINAPI *getsockname)(SOCKET_mfx, void *, int *);
    int (WINAPI *closesocket)(SOCKET_mfx);
    int (WINAPI *WSAGetLastError)(void);
    int (WINAPI *GetAddrInfoW)(const WCHAR *, const WCHAR *, const ADDRINFOW_mfx *, ADDRINFOW_mfx **);
    void (WINAPI *FreeAddrInfoW)(ADDRINFOW_mfx *);
    bool ok;
};
static Ws2 g_ws2 = {};
static uint8_t g_ws2_ready = 0;
static WINAPI __attribute__((noinline, cold)) const Ws2 *ws2_init_cold()
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt::SysvScopedLock l(mu);
    if (__atomic_load_n(&g_ws2_ready, __ATOMIC_RELAXED)) return &g_ws2;
    Ws2 r = {
        (decltype(Ws2::WSAStartup))tt_mfx_fn("ws2_32", "WSAStartup"),
        (decltype(Ws2::WSASocketW))tt_mfx_fn("ws2_32", "WSASocketW"),
        (decltype(Ws2::bind))tt_mfx_fn("ws2_32", "bind"),
        (decltype(Ws2::listen))tt_mfx_fn("ws2_32", "listen"),
        (decltype(Ws2::getsockname))tt_mfx_fn("ws2_32", "getsockname"),
        (decltype(Ws2::closesocket))tt_mfx_fn("ws2_32", "closesocket"),
        (decltype(Ws2::WSAGetLastError))tt_mfx_fn("ws2_32", "WSAGetLastError"),
        (decltype(Ws2::GetAddrInfoW))tt_mfx_fn("ws2_32", "GetAddrInfoW"),
        (decltype(Ws2::FreeAddrInfoW))tt_mfx_fn("ws2_32", "FreeAddrInfoW"),
        false,
    };
    r.ok = r.WSAStartup && r.WSASocketW && r.bind && r.listen && r.getsockname && r.closesocket && r.WSAGetLastError &&
           r.GetAddrInfoW && r.FreeAddrInfoW;
    /* MFStartup initialises Winsock on Windows (unless MFSTARTUP_NOSOCKET): one reference for MF's sockets */
    if (r.ok) { alignas(8) uint8_t wsadata[512]; r.ok = r.WSAStartup(0x0202, wsadata) == 0; }
    g_ws2 = r;
    __atomic_store_n(&g_ws2_ready, 1, __ATOMIC_RELEASE);
    return &g_ws2;
}
const Ws2 &ws2()
{
    return __builtin_expect(__atomic_load_n(&g_ws2_ready, __ATOMIC_ACQUIRE) != 0, 1) ? g_ws2 : *ws2_init_cold();
}
HRESULT wsa_error() { int e = ws2().WSAGetLastError(); return e ? hresult_from_win32((DWORD)e) : E_FAIL; }

/* the size of a Windows sockaddr of `family` (0: unsupported) */
size_t sockaddr_size(USHORT family)
{
    return family == AF_INET_W ? sizeof(SOCKADDR_IN_mfx) : family == AF_INET6_W ? sizeof(SOCKADDR_IN6_mfx) : 0;
}
/* reads a caller's sockaddr (family first) into `out` (a SOCKADDR_IN6_mfx-sized buffer); false if invalid */
bool read_sockaddr(const void *sa, size_t avail, uint8_t (&out)[sizeof(SOCKADDR_IN6_mfx)], USHORT *family)
{
    if (!sa || avail < 2 || !tt_peek_copy(family, sa, 2)) return false;
    size_t n = sockaddr_size(*family);
    if (!n || avail < n || !tt_peek_copy(out, sa, n)) return false;
    return true;
}
}   /* namespace */

/* MFCompareSockaddrAddresses(a, b): undocumented; TRUE when both name the same host address (ports ignored;
 * IPv6 scope ids compared) */
static WINAPI TT_NOSP BOOL tt_MFCompareSockaddrAddresses(const void *a, const void *b)
{
    uint8_t x[sizeof(SOCKADDR_IN6_mfx)], y[sizeof(SOCKADDR_IN6_mfx)];
    USHORT fa, fb;
    if (!read_sockaddr(a, sizeof x, x, &fa) || !read_sockaddr(b, sizeof y, y, &fb) || fa != fb) return FALSE;
    if (fa == AF_INET_W) {
        SOCKADDR_IN_mfx p, q; memcpy(&p, x, sizeof p); memcpy(&q, y, sizeof q);
        return !memcmp(p.addr, q.addr, sizeof p.addr);
    }
    SOCKADDR_IN6_mfx p, q; memcpy(&p, x, sizeof p); memcpy(&q, y, sizeof q);
    return !memcmp(p.addr, q.addr, sizeof p.addr) && p.scope_id == q.scope_id;
}
/* MFSetSockaddrAny(family, addr): undocumented; the wildcard address (port 0) of AF_INET or AF_INET6 */
static WINAPI TT_NOSP HRESULT tt_MFSetSockaddrAny(USHORT family, void *addr)
{
    if (!addr) return E_POINTER;
    size_t n = sockaddr_size(family);
    if (!n) return E_INVALIDARG;
    uint8_t buf[sizeof(SOCKADDR_IN6_mfx)] = {};
    memcpy(buf, &family, 2);
    return tt_poke_copy(addr, buf, n) ? S_OK : E_INVALIDARG;
}
/* MFGetNumericNameFromSockaddr@20(addr, cb_addr, name, &cch, flags): undocumented; the numeric host
 * ("192.0.2.1", "2001:db8::1"); cch in: the buffer's size, out: the characters with the NUL
 * (E_NOT_SUFFICIENT_BUFFER when it does not fit) */
static WINAPI HRESULT tt_MFGetNumericNameFromSockaddr(const void *sa, DWORD cb_sa, WCHAR *name, DWORD *cch, DWORD flags)
{
    (void)flags;
    if (!sa || !cch) return E_POINTER;
    DWORD cap = 0;
    if (!tt_mem_writable(cch, sizeof *cch) || !tt_peek_copy(&cap, cch, sizeof cap)) return E_INVALIDARG;
    uint8_t raw[sizeof(SOCKADDR_IN6_mfx)];
    USHORT family;
    if (!read_sockaddr(sa, cb_sa, raw, &family)) return E_INVALIDARG;
    char text[64] = {};
    if (family == AF_INET_W) {
        SOCKADDR_IN_mfx s; memcpy(&s, raw, sizeof s);
        if (!inet_ntop(AF_INET, s.addr, text, sizeof text)) return E_INVALIDARG;
    } else {
        SOCKADDR_IN6_mfx s; memcpy(&s, raw, sizeof s);
        if (!inet_ntop(AF_INET6, s.addr, text, sizeof text)) return E_INVALIDARG;
    }
    DWORD need = (DWORD)strlen(text) + 1;
    if (!name || cap < need) return tt::com_poke_u32_ms(cch, need) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
    WCHAR wtext[64];
    for (DWORD i = 0; i < need; i++) wtext[i] = (WCHAR)(unsigned char)text[i];
    if (!tt_poke_copy(name, wtext, (size_t)need * sizeof(WCHAR))) return E_INVALIDARG;
    return tt::com_poke_u32_ms(cch, need) ? S_OK : E_INVALIDARG;
}
/* MFGetSockaddrFromNumericName@12(name, addr, &cb): undocumented; parses a numeric IPv4/IPv6 host
 * ("192.0.2.1", "192.0.2.1:8080", "::1", "[::1]", "[::1]:554") into a sockaddr; cb in: the buffer's
 * size, out: the sockaddr's size */
static WINAPI HRESULT tt_MFGetSockaddrFromNumericName(const WCHAR *name, void *addr, DWORD *cb)
{
    if (!name || !addr || !cb) return E_POINTER;
    DWORD in_cb = 0;
    if (!tt_mem_writable(cb, sizeof *cb) || !tt_peek_copy(&in_cb, cb, sizeof in_cb)) return E_INVALIDARG;
    std::u16string wname;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, wname, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    const size_t len = wname.size();
    if (!len || len >= 80) return E_INVALIDARG;
    char raw_s[80];
    for (size_t i = 0; i < len; i++) {
        if (wname[i] > 0x7F) return E_INVALIDARG;
        raw_s[i] = (char)wname[i];
    }
    raw_s[len] = 0;
    char host[80] = {};
    USHORT port = 0;
    bool bracketed = false;
    const char *port_str = nullptr;
    if (raw_s[0] == '[') {
        const char *rb = strchr(raw_s + 1, ']');
        if (!rb) return E_INVALIDARG;
        size_t hlen = (size_t)(rb - (raw_s + 1));
        if (!hlen || hlen >= sizeof host) return E_INVALIDARG;
        memcpy(host, raw_s + 1, hlen);
        host[hlen] = 0;
        bracketed = true;
        if (rb[1] == ':') port_str = rb + 2;
        else if (rb[1] != 0) return E_INVALIDARG;
    } else {
        const char *c1 = strchr(raw_s, ':');
        const char *c2 = c1 ? strchr(c1 + 1, ':') : nullptr;
        if (c1 && !c2) {   /* single colon: IPv4:port */
            size_t hlen = (size_t)(c1 - raw_s);
            if (!hlen || hlen >= sizeof host) return E_INVALIDARG;
            memcpy(host, raw_s, hlen);
            host[hlen] = 0;
            port_str = c1 + 1;
        } else {
            memcpy(host, raw_s, len + 1);
        }
    }
    if (port_str) {
        if (!*port_str) return E_INVALIDARG;
        unsigned long v = 0;
        for (const char *q = port_str; *q; q++) {
            if (*q < '0' || *q > '9') return E_INVALIDARG;
            v = v * 10 + (unsigned long)(*q - '0');
            if (v > 65535) return E_INVALIDARG;
        }
        port = (USHORT)v;
    }
    uint8_t buf[sizeof(SOCKADDR_IN6_mfx)] = {};
    size_t size;
    USHORT be_port = htons(port);
    SOCKADDR_IN_mfx v4 = {};
    SOCKADDR_IN6_mfx v6 = {};
    if (!bracketed && inet_pton(AF_INET, host, v4.addr) == 1) {
        v4.family = AF_INET_W; v4.port = be_port;
        memcpy(buf, &v4, sizeof v4); size = sizeof v4;
    } else if (inet_pton(AF_INET6, host, v6.addr) == 1) {
        v6.family = AF_INET6_W; v6.port = be_port;
        memcpy(buf, &v6, sizeof v6); size = sizeof v6;
    } else return E_INVALIDARG;
    if (in_cb < size) { (void)tt_poke(cb, (DWORD)size); return E_NOT_SUFFICIENT_BUFFER; }
    if (!tt_poke_copy(addr, buf, size)) return E_INVALIDARG;
    if (!tt_poke(cb, (DWORD)size)) return E_INVALIDARG;
    return S_OK;
}

/* MFBeginGetHostByName(name, callback, state) / MFEndGetHostByName(result, addr, &cb): undocumented; resolves
 * `name` (ws2_32 GetAddrInfoW, on a work queue thread) and hands the first address back like
 * MFGetSockaddrFromNumericName does */
namespace {
pthread_mutex_t host_lookup_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<const void *> live_host_lookups;

class HostLookup final : public tt::Com<HostLookup, tt::IUnknown> {
    LONG own_refs_ = 1;
public:
    std::vector<WCHAR> name;
    uint8_t addr[sizeof(SOCKADDR_IN6_mfx)] = {};
    size_t size = 0;
    HRESULT status = E_PENDING_;
    static constexpr HRESULT E_PENDING_ = (HRESULT)0x8000000A;
    HostLookup() = default;
    bool publish()
    {
        tt::SysvScopedLock l(host_lookup_live_lock);
        if (!tt::try_hash_insert_probe(live_host_lookups)) return false;
        live_host_lookups.insert(static_cast<tt::IUnknown *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(host_lookup_live_lock);
        live_host_lookups.erase(static_cast<tt::IUnknown *>(this));
    }
    ~HostLookup() { unreg(); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(unreg(); delete this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
};
HostLookup *acquire_own_host_lookup(tt::IUnknown *obj)
{
    if (!obj) return nullptr;
    tt::ScopedLock l(host_lookup_live_lock);
    if (!live_host_lookups.count(obj)) return nullptr;
    HostLookup *hl = static_cast<HostLookup *>(obj);
    return hl->try_addref() ? hl : nullptr;
}
struct LookupWork { IMFAsyncResult_ *result; HostLookup *lookup; };
void run_lookup(void *ctx)
{
    LookupWork *w = (LookupWork *)ctx;
    IMFAsyncResult_ *result = w->result;
    HostLookup *l = w->lookup;
    delete w;
    tt::CallRefs refs;
    refs.hold(l);
    refs.hold(result);
    const Ws2 &ws = ws2();
    HRESULT hr = E_FAIL;
    if (ws.ok) {
        ADDRINFOW_mfx hints = {}, *res = nullptr;
        hints.ai_family = 0;   /* AF_UNSPEC */
        int r = ws.GetAddrInfoW(l->name.data(), nullptr, &hints, &res);
        hr = r ? hresult_from_win32((DWORD)r) : MF_E_NOT_FOUND;
        for (ADDRINFOW_mfx *a = res; a; a = a->ai_next) {
            USHORT fam = (USHORT)a->ai_family;
            size_t n = sockaddr_size(fam);
            if (!n || a->ai_addrlen < n || !a->ai_addr) continue;
            memcpy(l->addr, a->ai_addr, n);
            l->size = n;
            hr = S_OK;
            break;
        }
        if (res) ws.FreeAddrInfoW(res);
    }
    __atomic_store_n(&l->status, hr, __ATOMIC_RELEASE);
    result->SetStatus(hr);
    tt_mf_invoke(result);
}
}   /* namespace */

static WINAPI HRESULT tt_MFBeginGetHostByName(const WCHAR *name, IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!name || !cb) return E_POINTER;
    if (!tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
    if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
    std::u16string host;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, host, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (host.empty()) return E_INVALIDARG;
    size_t need = 0;
    if (!tt::checked_add(host.size(), (size_t)1u, &need)) return E_OUTOFMEMORY;
    HostLookup *l = new (std::nothrow) HostLookup;
    if (!l) return E_OUTOFMEMORY;
    if (!tt::try_vec_grow(l->name, need)) { l->Release(); return E_OUTOFMEMORY; }
    l->name.assign(reinterpret_cast<const WCHAR *>(host.data()),
                   reinterpret_cast<const WCHAR *>(host.data() + host.size()));
    l->name.push_back(0);
    if (!l->publish()) { l->Release(); return E_OUTOFMEMORY; }
    IMFAsyncResult_ *r = nullptr;
    HRESULT hr = tt_mf_create_async_result(l, cb, state, &r);
    if (hr < 0) { l->Release(); return hr; }
    auto *w = new (std::nothrow) LookupWork{ r, l };
    if (!w) { r->Release(); l->Release(); return E_OUTOFMEMORY; }
    r->AddRef();
    l->AddRef();
    tt_mf_queue_work(run_lookup, w);
    r->Release();
    l->Release();
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_MFEndGetHostByName(IMFAsyncResult_ *result, void *addr, DWORD *cb)
{
    if (!result || !addr || !cb) return E_POINTER;
    if (!tt_mem_writable(cb, sizeof *cb)) return E_INVALIDARG;
    if (!tt_probe_com_iface(result, 8, true)) return E_INVALIDARG;
    tt::IUnknown *obj = nullptr;
    HRESULT hr;
    { tt::AppCall ac; hr = result->GetObject(&obj); }
    if (hr < 0) return hr;
    if (!obj) return E_INVALIDARG;
    tt::CallRefs refs;
    refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    HostLookup *l = acquire_own_host_lookup(obj);
    if (l) refs.hold(l, [](void *p) { static_cast<HostLookup *>(p)->Release(); });
    refs.undo(obj);
    if (!l) return E_INVALIDARG;
    hr = __atomic_load_n(&l->status, __ATOMIC_ACQUIRE);
    if (hr >= 0) {
        DWORD have = 0;
        if (!tt_peek_copy(&have, cb, sizeof(have))) return E_INVALIDARG;
        if (have < l->size) {
            if (!tt_poke(cb, (DWORD)l->size)) return E_INVALIDARG;
            hr = E_NOT_SUFFICIENT_BUFFER;
        } else if (!tt_poke_copy(addr, l->addr, l->size) || !tt_poke(cb, (DWORD)l->size)) {
            hr = E_INVALIDARG;
        }
    }
    return hr;
}

namespace {
/* an overlapped socket of `af`/`type`/`proto`, bound to the wildcard address at `port` (host order) */
HRESULT bound_socket(int af, int type, int proto, USHORT port, SOCKET_mfx *out)
{
    *out = INVALID_SOCKET_;
    const Ws2 &ws = ws2();
    if (!ws.ok) return E_FAIL;
    size_t n = sockaddr_size((USHORT)af);
    if (!n) return E_INVALIDARG;
    SOCKET_mfx s = ws.WSASocketW(af, type, proto, nullptr, 0, 1 /* WSA_FLAG_OVERLAPPED */);
    if (s == INVALID_SOCKET_) return wsa_error();
    uint8_t sa[sizeof(SOCKADDR_IN6_mfx)] = {};
    USHORT fam = (USHORT)af, be_port = htons(port);
    memcpy(sa, &fam, 2);
    memcpy(sa + 2, &be_port, 2);
    if (ws.bind(s, sa, (int)n)) { HRESULT hr = wsa_error(); ws.closesocket(s); return hr; }
    *out = s;
    return S_OK;
}
USHORT socket_port(SOCKET_mfx s)
{
    uint8_t sa[sizeof(SOCKADDR_IN6_mfx)] = {};
    int len = sizeof sa;
    if (ws2().getsockname(s, sa, &len) || len < 4) return 0;
    USHORT be;
    memcpy(&be, sa + 2, 2);
    return ntohs(be);
}
}   /* namespace */

/* MFCreateSocket(af, type, protocol, &socket): undocumented; an overlapped Winsock socket */
static WINAPI HRESULT tt_MFCreateSocket(int af, int type, int proto, SOCKET_mfx *out)
{
    if (!out) return E_POINTER;
    if (!tt_poke(out, INVALID_SOCKET_)) return E_INVALIDARG;
    if (!sockaddr_size((USHORT)af)) return E_INVALIDARG;
    const Ws2 &ws = ws2();
    if (!ws.ok) return E_FAIL;
    SOCKET_mfx s = ws.WSASocketW(af, type, proto, nullptr, 0, 1);
    if (s == INVALID_SOCKET_) return wsa_error();
    if (!tt_poke(out, s)) { ws.closesocket(s); return E_INVALIDARG; }
    return S_OK;
}
/* MFCreateSocketListener(af, port, &socket): undocumented; a listening TCP socket on the wildcard address */
static WINAPI HRESULT tt_MFCreateSocketListener(int af, USHORT port, SOCKET_mfx *out)
{
    if (!out) return E_POINTER;
    if (!tt_poke(out, INVALID_SOCKET_)) return E_INVALIDARG;
    SOCKET_mfx s;
    HRESULT hr = bound_socket(af, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */, port, &s);
    if (hr < 0) return hr;
    if (ws2().listen(s, 0x7FFFFFFF /* SOMAXCONN */)) { hr = wsa_error(); ws2().closesocket(s); return hr; }
    if (!tt_poke(out, s)) { ws2().closesocket(s); return E_INVALIDARG; }
    return S_OK;
}
/* MFCreateUdpSockets@36(local_addr, cb_local, min_port, max_port, flags, &rtp, &rtcp, &rtp_port, &rtcp_port):
 * undocumented; two UDP sockets on an even port and the next one (the RTP/RTCP pair) in [min_port, max_port]
 * (or any free pair when min_port == 0); local_addr optional (AF_INET when NULL) */
static WINAPI HRESULT tt_MFCreateUdpSockets(const void *local_addr, DWORD cb_local, DWORD min_port, DWORD max_port, DWORD flags,
                                            SOCKET_mfx *rtp, SOCKET_mfx *rtcp, USHORT *rtp_port, USHORT *rtcp_port)
{
    (void)flags;
    if (!rtp || !rtcp) return E_POINTER;
    if (!tt_mem_writable(rtp, sizeof *rtp) || !tt_mem_writable(rtcp, sizeof *rtcp)) return E_INVALIDARG;
    if (rtp_port && !tt_mem_writable(rtp_port, sizeof *rtp_port)) return E_INVALIDARG;
    if (rtcp_port && !tt_mem_writable(rtcp_port, sizeof *rtcp_port)) return E_INVALIDARG;
    if (!tt_poke(rtp, INVALID_SOCKET_) || !tt_poke(rtcp, INVALID_SOCKET_)) return E_INVALIDARG;
    USHORT zport = 0;
    if (rtp_port && !tt_poke_copy(rtp_port, &zport, sizeof zport)) return E_INVALIDARG;
    if (rtcp_port && !tt_poke_copy(rtcp_port, &zport, sizeof zport)) return E_INVALIDARG;
    int af = AF_INET_W;
    if (local_addr) {
        uint8_t raw[sizeof(SOCKADDR_IN6_mfx)];
        USHORT fam = 0;
        if (!read_sockaddr(local_addr, cb_local, raw, &fam)) return E_INVALIDARG;
        af = fam;
    }
    if (min_port > 0xFFFE || (max_port && max_port > 0xFFFF) || (max_port && min_port > max_port)) return E_INVALIDARG;
    unsigned hi = max_port ? max_port : 0xFFFFu;
    HRESULT hr = E_FAIL;
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        unsigned want = min_port ? ((min_port + 1u) & ~1u) + 2 * attempt : 0;
        if (want && want + 1 > hi) break;
        SOCKET_mfx a, b;
        hr = bound_socket(af, 2 /* SOCK_DGRAM */, 17 /* IPPROTO_UDP */, (USHORT)want, &a);
        if (hr < 0) continue;
        USHORT got = socket_port(a);
        if (!got || (got & 1) || got == 0xFFFF || (max_port && (unsigned)got + 1 > hi)) { ws2().closesocket(a); hr = E_FAIL; continue; }
        hr = bound_socket(af, 2, 17, (USHORT)(got + 1), &b);
        if (hr < 0) { ws2().closesocket(a); continue; }
        USHORT p2 = (USHORT)(got + 1);
        if (!tt_poke(rtp, a) || !tt_poke(rtcp, b) ||
            (rtp_port && !tt_poke_copy(rtp_port, &got, sizeof got)) ||
            (rtcp_port && !tt_poke_copy(rtcp_port, &p2, sizeof p2))) {
            (void)tt_poke(rtp, INVALID_SOCKET_);
            (void)tt_poke(rtcp, INVALID_SOCKET_);
            ws2().closesocket(b);
            ws2().closesocket(a);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    return hr;
}

/* MFGetAdaptersAddresses@8(family, &list) / MFFreeAdaptersAddresses@4(list): undocumented; iphlpapi's
 * GetAdaptersAddresses in one allocation the second call frees */
static WINAPI HRESULT tt_MFGetAdaptersAddresses(ULONG family, void **out)
{
    if (!out) return E_POINTER;
    if (!tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    void *zero = nullptr;
    if (!tt_poke_copy(out, &zero, sizeof zero)) return E_INVALIDARG;
    typedef ULONG (WINAPI *gaa_t)(ULONG, ULONG, void *, void *, ULONG *);
    const gaa_t gaa = (gaa_t)tt_mfx_fn("iphlpapi", "GetAdaptersAddresses");
    if (!gaa) return E_FAIL;
    ULONG size = 16384;
    for (int tries = 0; tries < 4; tries++) {
        void *buf = tt_CoTaskMemAlloc(size);
        if (!buf) return E_OUTOFMEMORY;
        memset(buf, 0, size);
        ULONG want = size;
        ULONG r = gaa(family, 0, nullptr, buf, &want);
        if (!r) {
            if (!tt_poke_copy(out, &buf, sizeof buf)) { tt_CoTaskMemFree(buf); return E_INVALIDARG; }
            return S_OK;
        }
        tt_CoTaskMemFree(buf);
        if (r != 111 /* ERROR_BUFFER_OVERFLOW */ || want <= size) return hresult_from_win32(r);
        size = want;
    }
    return hresult_from_win32(111);
}
static WINAPI HRESULT tt_MFFreeAdaptersAddresses(void *list) { co_free(list); return S_OK; }

/* ================================================================== mf.dll: PROPVARIANT and property store helpers */

namespace {
constexpr HRESULT DISP_E_TYPEMISMATCH_ = (HRESULT)0x80020005;
/* element size of a VT_VECTOR | base this code appends to / extracts from (0: unsupported) */
size_t vector_elem_size(USHORT base)
{
    if (base == VT_CLSID) return sizeof(GUID);
    if (base == VT_LPWSTR || base == VT_LPSTR) return sizeof(void *);
    if (base == VT_VARIANT) return sizeof(PROPVARIANT);
    return pv_fixed_size(base);
}
/* a CoTaskMemAlloc'd copy of an LPWSTR/LPSTR element (probed) */
HRESULT dup_string(USHORT base, const void *s, void **out)
{
    *out = nullptr;
    if (!s) return S_OK;
    if (base == VT_LPWSTR) {
        std::u16string tmp;
        tt_probe_str_status st = tt_peek_cstr_u16((const WCHAR *)s, tmp, SIZE_MAX / sizeof(WCHAR), false);
        if (st == TT_PROBE_STR_OOM) return E_OUTOFMEMORY;
        if (st != TT_PROBE_STR_OK) return E_INVALIDARG;
        size_t cb = (tmp.size() + 1) * sizeof(WCHAR);
        void *p = co_alloc(cb);
        if (!p) return E_OUTOFMEMORY;
        memcpy(p, tmp.c_str(), cb);
        *out = p;
        return S_OK;
    }
    std::string tmp;
    tt_probe_str_status st = tt_peek_cstr_u8((const char *)s, tmp, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OOM) return E_OUTOFMEMORY;
    if (st != TT_PROBE_STR_OK) return E_INVALIDARG;
    size_t cb = tmp.size() + 1;
    void *p = co_alloc(cb);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, tmp.c_str(), cb);
    *out = p;
    return S_OK;
}
/* copies element `src` (of a VT_VECTOR | base) to `dst` (an element slot), duplicating what it owns */
HRESULT copy_element(USHORT base, void *dst, const void *src)
{
    size_t es = vector_elem_size(base);
    if (base == VT_VARIANT) {
        PROPVARIANT snap{};
        if (!tt_peek_copy(&snap, src, sizeof snap)) return E_INVALIDARG;
        return prop_copy((PROPVARIANT *)dst, &snap);
    }
    if (base == VT_LPWSTR || base == VT_LPSTR) {
        const void *s = nullptr;
        if (!tt_peek_copy(&s, src, sizeof s)) return E_INVALIDARG;
        void *d = nullptr;
        HRESULT hr = dup_string(base, s, &d);
        if (hr < 0) return hr;
        memcpy(dst, &d, sizeof d);
        return S_OK;
    }
    return tt_peek_copy(dst, src, es) ? S_OK : E_INVALIDARG;
}
/* releases what an element slot copied by copy_element owns */
void free_element(USHORT base, void *slot)
{
    if (base == VT_VARIANT) prop_clear((PROPVARIANT *)slot);
    else if (base == VT_LPWSTR || base == VT_LPSTR) { void *s; memcpy(&s, slot, sizeof s); co_free(s); }
}
/* the element view of a scalar PROPVARIANT of type `base` (where its value lives) */
const void *scalar_element(const PROPVARIANT &p, USHORT base)
{
    if (base == VT_CLSID) return p.puuid;
    if (base == VT_LPWSTR || base == VT_LPSTR) return &p.pwszVal;
    return &p.ulVal;
}
}   /* namespace */

/* AppendPropVariant(dest, src): undocumented; appends `src` to the vector `dest` (VT_EMPTY becomes a
 * VT_VECTOR | VT_VARIANT; a typed vector takes a scalar or a vector of its element type) */
static WINAPI HRESULT tt_AppendPropVariant(PROPVARIANT *dst, const PROPVARIANT *src)
{
    if (!dst || !src) return E_POINTER;
    PROPVARIANT d{}, s{};
    if (!tt_mem_writable(dst, sizeof *dst) || !tt_peek_copy(&d, dst, sizeof d) || !tt_peek_copy(&s, src, sizeof s)) return E_INVALIDARG;
    if (d.vt == VT_EMPTY) { memset(&d, 0, sizeof d); d.vt = VT_VECTOR | VT_VARIANT; }
    if (!(d.vt & VT_VECTOR) || (d.vt & ~(VT_VECTOR | VT_TYPEMASK))) return DISP_E_TYPEMISMATCH_;
    USHORT base = d.vt & VT_TYPEMASK;
    size_t es = vector_elem_size(base);
    if (!es) return DISP_E_TYPEMISMATCH_;
    /* what to append: m elements at `from` */
    const uint8_t *from;
    bool from_guest = false;
    ULONG m;
    if (base == VT_VARIANT) { from = (const uint8_t *)&s; m = 1; }
    else if (s.vt == d.vt) { from = s.blob.pBlobData; from_guest = true; m = s.blob.cbSize; if (m && !from) return E_INVALIDARG; }
    else if (s.vt == base) {
        from = (const uint8_t *)scalar_element(s, base); m = 1;
        if (base == VT_CLSID) { from_guest = true; if (!from) return E_INVALIDARG; }
    } else return DISP_E_TYPEMISMATCH_;
    ULONG n = d.blob.cbSize;
    if (n && !d.blob.pBlobData) return E_INVALIDARG;
    size_t old_bytes = 0, add_bytes = 0, total = 0;
    if (n > UINT32_MAX - m || !tt::checked_mul((size_t)n, es, &old_bytes) ||
        !tt::checked_mul((size_t)m, es, &add_bytes) || !tt::checked_add(old_bytes, add_bytes, &total))
        return E_INVALIDARG;
    if (old_bytes && !tt_mem_readable(d.blob.pBlobData, old_bytes)) return E_INVALIDARG;
    if (add_bytes && from_guest && !tt_mem_readable(from, add_bytes)) return E_INVALIDARG;
    size_t alloc_sz = total ? total : 1;
    uint8_t *elems = (uint8_t *)tt_CoTaskMemAlloc(alloc_sz);
    if (!elems) return E_OUTOFMEMORY;
    memset(elems, 0, alloc_sz);
    for (ULONG i = 0; i < m; i++) {
        HRESULT hr = copy_element(base, elems + old_bytes + (size_t)i * es, from + (size_t)i * es);
        if (hr < 0) {   /* drop what was copied so far */
            for (ULONG k = 0; k < i; k++) free_element(base, elems + old_bytes + (size_t)k * es);
            co_free(elems);
            return hr;
        }
    }
    if (old_bytes && !tt_peek_copy(elems, d.blob.pBlobData, old_bytes)) {
        for (ULONG k = 0; k < m; k++) free_element(base, elems + old_bytes + (size_t)k * es);
        co_free(elems);
        return E_INVALIDARG;
    }
    void *old_ptr = d.blob.pBlobData;
    d.blob.pBlobData = elems;
    d.blob.cbSize = n + m;
    if (!tt_poke_copy(dst, &d, sizeof d)) {
        for (ULONG k = 0; k < m; k++) free_element(base, elems + old_bytes + (size_t)k * es);
        co_free(elems);
        return E_INVALIDARG;
    }
    co_free(old_ptr);
    return S_OK;
}
/* ExtractPropVariant@12(src, index, dest): undocumented; element `index` of a vector as a scalar PROPVARIANT
 * (index 0 of a scalar: a copy) */
static WINAPI HRESULT tt_ExtractPropVariant(const PROPVARIANT *src, ULONG index, PROPVARIANT *dst)
{
    if (!src || !dst) return E_POINTER;
    PROPVARIANT s{}, out = {};
    if (!tt_peek_copy(&s, src, sizeof s) || !tt_mem_writable(dst, sizeof *dst)) return E_INVALIDARG;
    if (!(s.vt & VT_VECTOR)) {
        if (index) return E_INVALIDARG;
        HRESULT hr = prop_copy(&out, &s);
        if (hr >= 0 && !tt_poke_copy(dst, &out, sizeof out)) { prop_clear(&out); return E_INVALIDARG; }
        return hr;
    }
    USHORT base = s.vt & VT_TYPEMASK;
    size_t es = vector_elem_size(base);
    if (!es || (s.vt & ~(VT_VECTOR | VT_TYPEMASK))) return DISP_E_TYPEMISMATCH_;
    if (index >= s.blob.cbSize || !s.blob.pBlobData) return E_INVALIDARG;
    size_t off = 0;
    if (!tt::checked_mul((size_t)index, es, &off) || (uintptr_t)s.blob.pBlobData > UINTPTR_MAX - off) return E_INVALIDARG;
    const uint8_t *e = s.blob.pBlobData + off;
    if (!tt_mem_readable(e, es)) return E_INVALIDARG;
    HRESULT hr = S_OK;
    if (base == VT_VARIANT) {
        PROPVARIANT elem{};
        if (!tt_peek_copy(&elem, e, sizeof elem)) return E_INVALIDARG;
        hr = prop_copy(&out, &elem);
    } else if (base == VT_CLSID) {
        out.vt = VT_CLSID;
        out.puuid = (GUID *)co_alloc(sizeof(GUID));
        if (!out.puuid) return E_OUTOFMEMORY;
        if (!tt_peek_copy(out.puuid, e, sizeof(GUID))) { tt_CoTaskMemFree(out.puuid); return E_INVALIDARG; }
    } else {
        out.vt = base;
        void *slot = (base == VT_LPWSTR || base == VT_LPSTR) ? (void *)&out.pwszVal : (void *)&out.ulVal;
        hr = copy_element(base, slot, e);
    }
    if (hr >= 0 && !tt_poke_copy(dst, &out, sizeof out)) { prop_clear(&out); return E_INVALIDARG; }
    return hr;
}
/* ConvertPropVariant@8(var, vt): undocumented; converts `*var` in-place to `vt` via PropVariantChangeType */
static WINAPI HRESULT tt_ConvertPropVariant(PROPVARIANT *var, USHORT vt)
{
    if (!var) return E_POINTER;
    PROPVARIANT snap{}, out = {};
    if (!tt_mem_writable(var, sizeof *var) || !tt_peek_copy(&snap, var, sizeof snap)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *pvct_t)(PROPVARIANT *, const PROPVARIANT *, int, USHORT);
    const pvct_t change = (pvct_t)tt_mfx_fn("propsys", "PropVariantChangeType");
    if (!change) return E_FAIL;
    HRESULT hr = change(&out, &snap, 0, vt);
    if (hr < 0) return hr;
    if (!tt_poke_copy(var, &out, sizeof out)) { prop_clear(&out); return E_INVALIDARG; }
    prop_clear(&snap);
    return S_OK;
}

namespace {
/* copies src's values into dst; with `merge` only keys dst does not hold yet */
HRESULT copy_store(IPropertyStore_mfx *src, IPropertyStore_mfx *dst, bool merge)
{
    if (!src || !dst) return E_POINTER;
    if (!tt_probe_com_iface(src, 6, true) || !tt_probe_com_iface(dst, 7, true)) return E_INVALIDARG;
    DWORD n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = src->GetCount(&n); }
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        PROPERTYKEY key;
        { tt::AppCall app; hr = src->GetAt(i, &key); }
        if (hr < 0) break;
        if (merge) {
            PROPVARIANT have = {};
            HRESULT ghr;
            { tt::AppCall app; ghr = dst->GetValue(key, &have); }
            if (ghr >= 0 && have.vt != VT_EMPTY) { prop_clear(&have); continue; }
            prop_clear(&have);
        }
        tt::CallRefs refs;
        auto *v = static_cast<PROPVARIANT *>(tt_heap_alloc(sizeof(PROPVARIANT), true));
        if (!v) return E_OUTOFMEMORY;
        refs.hold(v, [](void *q) { auto *p = static_cast<PROPVARIANT *>(q); prop_clear(p); tt_heap_free(p); });
        { tt::AppCall app; hr = src->GetValue(key, v); }
        if (hr >= 0) { tt::AppCall app; hr = dst->SetValue(key, *v); }
    }
    return hr;
}
}   /* namespace */

/* CopyPropertyStore@12(src, dest, flags) / MergePropertyStore@12(src, dest, flags): undocumented; every
 * value of src into dest (Merge: only keys dest lacks) */
static WINAPI HRESULT tt_CopyPropertyStore(IPropertyStore_mfx *src, IPropertyStore_mfx *dst, DWORD flags)
{
    (void)flags;
    return copy_store(src, dst, false);
}
static WINAPI HRESULT tt_MergePropertyStore(IPropertyStore_mfx *src, IPropertyStore_mfx *dst, DWORD flags)
{
    (void)flags;
    return copy_store(src, dst, true);
}

/* MFReadSequencerSegmentOffset(var, &id, &offset): undocumented; reads back what MFCreateSequencerSegmentOffset made */
static WINAPI HRESULT tt_MFReadSequencerSegmentOffset(const PROPVARIANT *var, DWORD *id, LONGLONG *offset)
{
    if (!var || !id || !offset) return E_POINTER;
    if (!tt_mem_readable(var, sizeof *var) || !tt_mem_writable(id, sizeof *id) || !tt_mem_writable(offset, sizeof *offset))
        return E_INVALIDARG;
    PROPVARIANT snap = {};
    if (!tt_peek_copy(&snap, var, sizeof snap)) return E_INVALIDARG;
    tt::IUnknown *unk = (tt::IUnknown *)snap.punkVal;
    if (snap.vt != VT_UNKNOWN || !unk || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
    IMFAttributes_ *a = nullptr;
    HRESULT hr = with_sg(IID_IMFAttributes, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&a); });
    if (hr < 0 || !a) return E_INVALIDARG;
    if (!tt_probe_com_iface(a, 9, true)) { tt::com_release_safe(a); return E_INVALIDARG; }
    tt::CallRefs refs;
    refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
    UINT v = 0;
    ULONGLONG o = 0;
    hr = with_sg(MF_TOPONODE_SEQUENCE_ELEMENTID, [&](const GUID &g) { tt::AppCall app; return a->GetUINT32(g, &v); });
    if (hr >= 0) hr = with_sg(MF_EVENT_PRESENTATION_TIME_OFFSET, [&](const GUID &g) { tt::AppCall app; return a->GetUINT64(g, &o); });
    refs.undo(a);
    if (hr < 0) return E_INVALIDARG;
    LONGLONG off = (LONGLONG)o;
    if (!tt_poke(id, (DWORD)v) || !tt_poke_copy(offset, &off, sizeof(off))) return E_INVALIDARG;
    return S_OK;
}

/* ================================================================== mf.dll: activation objects */

TT_GUID(IID_IMFTranscodeProfile, 0x4adfdba3, 0x7ab0, 0x4953, 0xa6, 0x2b, 0x46, 0x1e, 0x7f, 0xf3, 0xda, 0x1e);
TT_GUID(IID_IMFTranscodeSinkInfoProvider, 0x8cffcd2e, 0x5a03, 0x4a3a, 0xaf, 0xf7, 0xed, 0xcd, 0x10, 0x7c, 0x62, 0x0e);
struct IMFTranscodeProfile_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAudioAttributes(IMFAttributes_ *attrs) = 0;
    virtual HRESULT WINAPI GetAudioAttributes(IMFAttributes_ **attrs) = 0;
    virtual HRESULT WINAPI SetVideoAttributes(IMFAttributes_ *attrs) = 0;
    virtual HRESULT WINAPI GetVideoAttributes(IMFAttributes_ **attrs) = 0;
    virtual HRESULT WINAPI SetContainerAttributes(IMFAttributes_ *attrs) = 0;
    virtual HRESULT WINAPI GetContainerAttributes(IMFAttributes_ **attrs) = 0;
};
struct MF_TRANSCODE_SINK_INFO_ { DWORD dwVideoStreamID; IMFMediaType_ *pVideoMediaType; DWORD dwAudioStreamID; IMFMediaType_ *pAudioMediaType; };
struct IMFTranscodeSinkInfoProvider_ : tt::IUnknown {
    virtual HRESULT WINAPI SetOutputFile(const WCHAR *path) = 0;
    virtual HRESULT WINAPI SetOutputByteStream(IMFActivate_ *bs_activate) = 0;
    virtual HRESULT WINAPI SetProfile(IMFTranscodeProfile_ *profile) = 0;
    virtual HRESULT WINAPI GetSinkInfo(MF_TRANSCODE_SINK_INFO_ *info) = 0;
};

namespace {
/* a fresh attribute store holding a copy of `src`'s items (nullptr for nullptr) */
HRESULT copy_attributes(IMFAttributes_ *src, IMFAttributes_ **out)
{
    *out = nullptr;
    if (!src) return S_OK;
    if (!tt_probe_com_iface(src, 33, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IMFAttributes_ *a = nullptr;
    HRESULT hr = tt_mf_create_attributes(&a);
    if (hr < 0 || !a) return hr < 0 ? hr : E_OUTOFMEMORY;
    refs.hold(a, [](void *q) { static_cast<IMFAttributes_ *>(q)->Release(); });
    { tt::AppCall app; hr = src->CopyAllItems(a); }
    if (hr < 0) return hr;
    refs.give(a);
    *out = a;
    return S_OK;
}

/* ---- IMFTranscodeProfile: three snapshots of the caller's attribute stores */
class TranscodeProfile final : public tt::Com<TranscodeProfile, IMFTranscodeProfile_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ObjRef<IMFAttributes_> *sets_[3] = {};   /* audio, video, container */
    HRESULT set(int i, IMFAttributes_ *attrs)
    {
        tt::SelfPin self_pin(static_cast<IMFTranscodeProfile_ *>(this));
        IMFAttributes_ *copy = nullptr;
        HRESULT hr = copy_attributes(attrs, &copy);   /* the caller's store, read outside our lock */
        if (hr < 0) return hr;
        ObjRef<IMFAttributes_> *next = nullptr;
        if (copy) {
            next = new (std::nothrow) ObjRef<IMFAttributes_>(copy);
            if (!next) { copy->Release(); return E_OUTOFMEMORY; }
        }
        ObjRef<IMFAttributes_> *old;
        {
            tt::SysvScopedLock l(lock_);
            old = sets_[i];
            sets_[i] = next;
        }
        if (old) old->drop();
        return S_OK;
    }
    HRESULT get(int i, IMFAttributes_ **out)
    {
        IMFAttributes_ *zero = nullptr;
        if (!out || !tt_probe_poke_copy(out, &zero, sizeof(zero))) return E_POINTER;
        tt::CallRefs refs;
        ObjRef<IMFAttributes_> *cur;
        {
            tt::SysvScopedLock l(lock_);
            cur = sets_[i];
            if (cur) cur->grab();
        }
        if (!cur) return S_OK;
        refs.hold(cur, [](void *p) { static_cast<ObjRef<IMFAttributes_> *>(p)->drop(); });
        IMFAttributes_ *copy = nullptr;
        HRESULT hr = copy_attributes(cur->ptr, &copy);   /* callers change their copy, not the profile */
        if (hr < 0) return hr;
        if (!tt_probe_poke_copy(out, &copy, sizeof(copy))) {
            if (copy) copy->Release();
            return E_POINTER;
        }
        return S_OK;
    }
public:
    ~TranscodeProfile() { for (ObjRef<IMFAttributes_> *a : sets_) if (a) a->drop(); pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFTranscodeProfile }); }
    HRESULT WINAPI SetAudioAttributes(IMFAttributes_ *a) override { return set(0, a); }
    HRESULT WINAPI GetAudioAttributes(IMFAttributes_ **a) override { return get(0, a); }
    HRESULT WINAPI SetVideoAttributes(IMFAttributes_ *a) override { return set(1, a); }
    HRESULT WINAPI GetVideoAttributes(IMFAttributes_ **a) override { return get(1, a); }
    HRESULT WINAPI SetContainerAttributes(IMFAttributes_ *a) override { return set(2, a); }
    HRESULT WINAPI GetContainerAttributes(IMFAttributes_ **a) override { return get(2, a); }
};

/* a media type of `major` with the profile stream attributes `attrs` */
HRESULT type_from_attributes(IMFAttributes_ *attrs, const GUID &major, IMFMediaType_ **out)
{
    *out = nullptr;
    if (!attrs) return S_OK;
    if (!tt_probe_com_iface(attrs, 33, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0 || !t) return hr < 0 ? hr : E_OUTOFMEMORY;
    refs.hold(t, [](void *q) { static_cast<IMFMediaType_ *>(q)->Release(); });
    { tt::AppCall app; hr = attrs->CopyAllItems(t); }
    if (hr >= 0) hr = t->SetGUID(MF_MT_MAJOR_TYPE, major);
    if (hr < 0) return hr;
    refs.give(t);
    *out = t;
    return S_OK;
}

/* what a transcode profile asks for: the container and the stream types */
struct TranscodeTargets {
    GUID container = {};
    IMFMediaType_ *video = nullptr, *audio = nullptr;
    ~TranscodeTargets() { if (video) video->Release(); if (audio) audio->Release(); }
    bool is_asf() const { return guid_eq(container, MFTranscodeContainerType_ASF_mfx); }
    /* the sink's stream identifiers: ASF stream numbers (1, 2), else the archive sinks' indices */
    DWORD video_id() const { return video ? (is_asf() ? 1 : 0) : (DWORD)-1; }
    DWORD audio_id() const { return audio ? (is_asf() ? (video ? 2 : 1) : (video ? 1 : 0)) : (DWORD)-1; }
};
HRESULT read_targets(IMFTranscodeProfile_ *profile, TranscodeTargets *t)
{
    if (!profile) return MF_E_TRANSCODE_INVALID_PROFILE_;
    if (!tt_probe_com_iface(profile, 9, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
    IMFAttributes_ *c = nullptr, *a = nullptr, *v = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = profile->GetContainerAttributes(&c); }
    if (hr < 0) {
        c = nullptr;
    } else {
        if (c) hold_c(c);
        if (!c || !tt_probe_com_iface(c, 33, true)) {
            hr = MF_E_TRANSCODE_NO_CONTAINERTYPE_;
        } else {
            GUID container = {};
            HRESULT ghr = with_sg(MF_TRANSCODE_CONTAINERTYPE_mfx, [&](const GUID &g) { tt::AppCall app; return c->GetGUID(g, &container); });
            if (ghr < 0) hr = MF_E_TRANSCODE_NO_CONTAINERTYPE_;
            else t->container = container;
        }
    }
    if (hr >= 0) { tt::AppCall app; hr = profile->GetAudioAttributes(&a); if (hr < 0) a = nullptr; else if (a) hold_c(a); }
    if (hr >= 0) { tt::AppCall app; hr = profile->GetVideoAttributes(&v); if (hr < 0) v = nullptr; else if (v) hold_c(v); }
    if (hr >= 0) hr = type_from_attributes(v, MFMediaType_Video, &t->video);
    if (hr >= 0 && t->video) hold_c(t->video);
    if (hr >= 0) hr = type_from_attributes(a, MFMediaType_Audio, &t->audio);
    if (hr >= 0 && t->audio) hold_c(t->audio);
    if (hr >= 0 && !t->video && !t->audio) hr = MF_E_TRANSCODE_PROFILE_NO_MATCHING_STREAMS_;
    if (hr >= 0) {
        if (t->audio) refs.give(t->audio);
        if (t->video) refs.give(t->video);
    } else {
        t->video = nullptr;
        t->audio = nullptr;
    }
    return hr;
}

/* the archive sink of `container` on `bs` */
HRESULT create_container_sink(const TranscodeTargets &t, IMFByteStream_ *bs, IMFMediaSink_ **out)
{
    typedef HRESULT (WINAPI *a_t)(IMFByteStream_ *, IMFMediaType_ *, IMFMediaSink_ **);
    typedef HRESULT (WINAPI *mp3_t)(IMFByteStream_ *, IMFMediaSink_ **);
    struct AvSink { GUID container; ArchiveKind kind; const char *dll, *fn; void *slot; /* the audio sinks */ };
    static AvSink sinks[] = {
        { { 0xdc6cd05d, 0xb9d0, 0x40ef, { 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a } }, ARCHIVE_MPEG4, nullptr, nullptr, nullptr },
        { { 0x9ba876f1, 0x419f, 0x4b77, { 0xa1, 0xe0, 0x35, 0x95, 0x9d, 0x9d, 0x40, 0x04 } }, ARCHIVE_FMPEG4, nullptr, nullptr, nullptr },
        { { 0x34c50167, 0x4472, 0x4f34, { 0x9e, 0xa0, 0xc4, 0x9f, 0xba, 0xcf, 0x03, 0x7d } }, ARCHIVE_3GP, nullptr, nullptr, nullptr },
        { { 0x6d8d91c3, 0x8c91, 0x4ed1, { 0x87, 0x42, 0x8c, 0x34, 0x7d, 0x5b, 0x44, 0xd0 } }, ARCHIVE_AC3, "mf", "MFCreateAC3MediaSink", nullptr },
        { { 0x132fd27d, 0x0f02, 0x43de, { 0xa3, 0x01, 0x38, 0xfb, 0xbb, 0xb3, 0x83, 0x4e } }, ARCHIVE_ADTS, "mf", "MFCreateADTSMediaSink", nullptr },
        { { 0x64c3453c, 0x0f26, 0x4741, { 0xbe, 0x63, 0x87, 0xbd, 0xf8, 0xbb, 0x93, 0x5b } }, ARCHIVE_WAVE, "mfsrcsnk", "MFCreateWAVEMediaSink", nullptr },
        { { 0xe438b912, 0x83f1, 0x4de6, { 0x9e, 0x3a, 0x9f, 0xfb, 0xc6, 0xdd, 0x24, 0xd1 } }, ARCHIVE_MP3, "mf", "MFCreateMP3MediaSink", nullptr },
    };
    if (t.is_asf()) return tt_mfx_create_asf_sink_for_types(bs, t.video, t.audio, out);
    for (AvSink &s : sinks) {
        if (!guid_eq(s.container, t.container)) continue;
        if (!s.fn) return tt_mfx_create_av_sink(s.kind, bs, t.video, t.audio, false, out);
        void *fn = tt_cached_builtin(&s.slot, s.dll, s.fn);
        if (!fn) return E_FAIL;
        if (t.video) return MF_E_TRANSCODE_PROFILE_NO_MATCHING_STREAMS_;   /* an audio-only container */
        return s.kind == ARCHIVE_MP3 ? ((mp3_t)fn)(bs, out) : ((a_t)fn)(bs, t.audio, out);
    }
    return MF_E_TRANSCODE_NO_CONTAINERTYPE_;
}

/* Refcounted box for guest COM pointers whose final Release() is probed and framed in tt::AppCall */
template <class T> struct GuestObjRef {
    T *ptr;
    LONG refs = 1;
    explicit GuestObjRef(T *p) : ptr(p) {}
    void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr;
            delete this;
            if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; p->Release(); }
        }
    }
};

/* ---- the transcode sink activate (+ IMFTranscodeSinkInfoProvider as an embedded tear-off) */
class TranscodeSinkActivate final : public ActivateBase<TranscodeSinkActivate> {
    struct Info final : IMFTranscodeSinkInfoProvider_ {
        TranscodeSinkActivate *owner;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI SetOutputFile(const WCHAR *path) override { return owner->set_file(path); }
        HRESULT WINAPI SetOutputByteStream(IMFActivate_ *a) override { return owner->set_stream(a); }
        HRESULT WINAPI SetProfile(IMFTranscodeProfile_ *p) override { return owner->set_profile(p); }
        HRESULT WINAPI GetSinkInfo(MF_TRANSCODE_SINK_INFO_ *info) override { return owner->sink_info(info); }
    } info_;
    pthread_mutex_t cfg_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<WCHAR> path_;
    GuestObjRef<IMFActivate_> *bs_activate_ = nullptr;
    GuestObjRef<IMFTranscodeProfile_> *profile_ = nullptr;

    template <class T> HRESULT swap_ref(GuestObjRef<T> *&slot, T *v, bool clear_path = false)
    {
        if (v && !tt_probe_com_iface(v, 3, true)) return E_INVALIDARG;
        AddRef();
        if (v) { tt::AppCall app; v->AddRef(); }
        GuestObjRef<T> *next = v ? new (std::nothrow) GuestObjRef<T>(v) : nullptr;
        if (v && !next) { { tt::AppCall app; v->Release(); } Release(); return E_OUTOFMEMORY; }
        GuestObjRef<T> *old;
        {
            tt::SysvScopedLock l(cfg_lock_);
            old = slot;
            slot = next;
            if (clear_path) path_.clear();
        }
        if (old) old->drop();
        Release();
        return S_OK;
    }
    template <class T> GuestObjRef<T> *take_ref(GuestObjRef<T> *slot)
    {
        tt::SysvScopedLock l(cfg_lock_);
        if (slot) slot->grab();
        return slot;
    }
public:
    TranscodeSinkActivate() { info_.owner = this; }
    void drain_derived_fields()
    {
        if (auto *b = bs_activate_) { bs_activate_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->drop(); }
        if (auto *p = profile_) { profile_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); p->drop(); }
    }
    ~TranscodeSinkActivate() { bs_activate_ = nullptr; profile_ = nullptr; pthread_mutex_destroy(&cfg_lock_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IMFTranscodeSinkInfoProvider) {
            AddRef();
            return tt_com_qi_publish_ref(out, &info_, &info_);
        }
        return qi(g, out, { &IID_IMFAttributes, &IID_IMFActivate });
    }
    HRESULT set_file(const WCHAR *path)
    {
        if (!path) return E_INVALIDARG;
        std::u16string snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(path, snap, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        size_t need = 0;
        if (!tt::checked_add(snap.size(), (size_t)1u, &need)) return E_OUTOFMEMORY;
        std::vector<WCHAR> tmp;
        if (!tt::try_vec_grow(tmp, need)) return E_OUTOFMEMORY;
        tmp.resize(need, 0);
        if (!snap.empty()) memcpy(tmp.data(), snap.data(), snap.size() * sizeof(WCHAR));
        GuestObjRef<IMFActivate_> *old_bs = nullptr;
        {
            tt::SysvScopedLock l(cfg_lock_);
            path_.swap(tmp);
            old_bs = bs_activate_;
            bs_activate_ = nullptr;
        }
        if (old_bs) old_bs->drop();
        return S_OK;
    }
    HRESULT set_stream(IMFActivate_ *a) { if (!a || !tt_probe_com_iface(a, 34, true)) return E_INVALIDARG; return swap_ref(bs_activate_, a, true); }
    HRESULT set_profile(IMFTranscodeProfile_ *p) { if (!p || !tt_probe_com_iface(p, 9, true)) return E_INVALIDARG; return swap_ref(profile_, p); }
    HRESULT sink_info(MF_TRANSCODE_SINK_INFO_ *info)
    {
        if (!info || !tt_poke_zero(info, sizeof *info)) return E_POINTER;
        tt::CallRefs out_refs;
        auto hold_out = [&](void *q) { if (q) out_refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
        IMFMediaType_ *vid = nullptr, *aud = nullptr;
        DWORD vid_id = (DWORD)-1, aud_id = (DWORD)-1;
        HRESULT hr = S_OK;
        {
            tt::CallRefs refs;
            GuestObjRef<IMFTranscodeProfile_> *p = take_ref(profile_);
            if (!p) return MF_E_TRANSCODE_INVALID_PROFILE_;
            refs.hold(p, [](void *q) { static_cast<GuestObjRef<IMFTranscodeProfile_> *>(q)->drop(); });
            TranscodeTargets t;
            hr = read_targets(p->ptr, &t);
            vid = t.video; t.video = nullptr;
            aud = t.audio; t.audio = nullptr;
            vid_id = vid ? (t.is_asf() ? 1 : 0) : (DWORD)-1;
            aud_id = aud ? (t.is_asf() ? (vid ? 2 : 1) : (vid ? 1 : 0)) : (DWORD)-1;
            hold_out(vid);
            hold_out(aud);
        }
        if (hr < 0) return hr;
        MF_TRANSCODE_SINK_INFO_ out = {};
        out.dwVideoStreamID = vid_id;
        out.dwAudioStreamID = aud_id;
        out.pVideoMediaType = vid;
        out.pAudioMediaType = aud;
        if (!tt_poke_copy(info, &out, sizeof out)) return E_POINTER;
        if (vid) out_refs.give(vid);
        if (aud) out_refs.give(aud);
        return S_OK;
    }
    HRESULT create(tt::IUnknown **out)
    {
        tt::CallRefs out_ref;
        IMFMediaSink_ *sink = nullptr;
        HRESULT hr = S_OK;
        {
            tt::CallRefs refs;
            auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
            GuestObjRef<IMFTranscodeProfile_> *p = take_ref(profile_);
            if (p) refs.hold(p, [](void *q) { static_cast<GuestObjRef<IMFTranscodeProfile_> *>(q)->drop(); });
            GuestObjRef<IMFActivate_> *bsa = take_ref(bs_activate_);
            if (bsa) refs.hold(bsa, [](void *q) { static_cast<GuestObjRef<IMFActivate_> *>(q)->drop(); });
            tt::BoxVec<WCHAR> path;
            if (!path.v) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(cfg_lock_);
                if (!tt::try_vec_grow(*path.v, path_.size())) return E_OUTOFMEMORY;
                *path.v = path_;
            }
            TranscodeTargets t;
            hr = p ? read_targets(p->ptr, &t) : MF_E_TRANSCODE_INVALID_PROFILE_;
            if (t.video) { hold_c(t.video); }
            if (t.audio) { hold_c(t.audio); }
            IMFByteStream_ *bs = nullptr;
            if (hr >= 0) {
                if (bsa) {
                    if (!tt_probe_com_iface(bsa->ptr, 34, true)) hr = E_INVALIDARG;
                    else { hr = with_sg(IID_IMFByteStream, [&](const GUID &g) { tt::AppCall app; return bsa->ptr->ActivateObject(g, (void **)&bs); }); if (hr < 0) bs = nullptr; }
                }
                else if (!path.v->empty()) hr = tt_mf_create_file(3 /* MF_ACCESSMODE_READWRITE */, 4 /* MF_OPENMODE_DELETE_IF_EXIST */, path.v->data(), &bs);
                else hr = MF_E_NOT_INITIALIZED;
            }
            if (bs) hold_c(bs);
            if (hr >= 0 && (!bs || !tt_probe_com_iface(bs, 17, true))) hr = E_UNEXPECTED_;
            if (hr >= 0) hr = create_container_sink(t, bs, &sink);
            t.video = nullptr;
            t.audio = nullptr;
            if (hr >= 0 && sink)
                out_ref.hold(sink, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        }
        if (hr < 0) return hr;
        if (!tt_poke(out, static_cast<tt::IUnknown *>(sink))) return E_POINTER;
        if (sink) out_ref.give(sink);
        return S_OK;
    }
};

/* ---- encoder activates: the first registered encoder MFT producing `type`, configured for it */
class EncoderActivate final : public ActivateBase<EncoderActivate> {
    IMFMediaType_ *type_;
    IPropertyStore_mfx *props_;
    bool video_;
public:
    EncoderActivate(IMFMediaType_ *type, IPropertyStore_mfx *props, bool video) : type_(type), props_(props), video_(video)
    {
        tt::com_addref_safe(type_);
        tt::com_addref_safe(props_);
    }
    void drain_derived_fields()
    {
        if (IMFMediaType_ *t = type_) { type_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(t); }
        if (IPropertyStore_mfx *p = props_) { props_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(p); }
    }
    ~EncoderActivate() { type_ = nullptr; props_ = nullptr; }
    HRESULT create(tt::IUnknown **out)
    {
        struct TypeInfo { GUID major, sub; } info = { video_ ? MFMediaType_Video : MFMediaType_Audio, {} };
        HRESULT ghr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type_->GetGUID(g, &info.sub); });
        if (ghr < 0) return MF_E_INVALIDMEDIATYPE;
        typedef HRESULT (WINAPI *enum_t)(GUID, UINT, const TypeInfo *, const TypeInfo *, IMFActivate_ ***, UINT *);
        const enum_t mft_enum = (enum_t)tt_mfx_fn("mfplat", "MFTEnumEx");
        if (!mft_enum) return E_FAIL;
        tt::CallRefs out_ref;
        IMFTransform_ *mft = nullptr;
        HRESULT hr = S_OK;
        {
            tt::CallRefs refs;
            auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
            IMFActivate_ **acts = nullptr;
            UINT n = 0;
            hr = mft_enum(video_ ? MFT_CATEGORY_VIDEO_ENCODER : MFT_CATEGORY_AUDIO_ENCODER, 0x3F /* MFT_ENUM_FLAG_ALL */,
                          nullptr, &info, &acts, &n);
            if (acts) {
                refs.hold(acts, co_free);
                for (UINT i = 0; i < n; i++) hold_c(acts[i]);
            }
            if (hr >= 0 && n) {
                if (!tt_probe_com_iface(acts[0], 34, true)) hr = E_FAIL;
                else hr = with_sg(IID_IMFTransform, [&](const GUID &g) { tt::AppCall app; return acts[0]->ActivateObject(g, (void **)&mft); });
            }
            if (mft) hold_c(mft);
            if (hr < 0) return hr;
            if (!mft) return MF_E_TOPO_CODEC_NOT_FOUND;
            if (!tt_probe_com_iface(mft, 17, true)) return E_FAIL;
            { tt::AppCall app; hr = mft->SetOutputType(0, type_, 0); }
            if (hr >= 0 && props_) {   /* the encoding configuration goes to the encoder's own store */
                IPropertyStore_mfx *store = nullptr;
                HRESULT qhr = with_sg(IID_IPropertyStore_mf, [&](const GUID &g) { tt::AppCall app; return mft->QueryInterface(g, (void **)&store); });
                if (qhr >= 0 && store) {
                    hold_c(store);
                    if (tt_probe_com_iface(store, 7, true)) copy_store(props_, store, false);
                    refs.undo(store);
                }
            }
            if (hr < 0) return hr;
            out_ref.hold(mft, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            refs.give(mft);
        }
        if (!tt_poke(out, static_cast<tt::IUnknown *>(mft))) return E_POINTER;
        out_ref.give(mft);
        return S_OK;
    }
};

/* ---- the device source activate: MFCreateDeviceSource on its attributes */
class DeviceSourceActivate final : public ActivateBase<DeviceSourceActivate> {
public:
    HRESULT create(tt::IUnknown **out)
    {
        typedef HRESULT (WINAPI *ds_t)(IMFAttributes_ *, IMFMediaSource_ **);
        const ds_t create_ds = (ds_t)tt_mfx_fn("mf", "MFCreateDeviceSource");
        if (!create_ds) return E_FAIL;
        IMFMediaSource_ *src = nullptr;
        HRESULT hr = create_ds(this, &src);
        if (hr < 0) return hr;
        *out = src;
        return S_OK;
    }
};
}   /* namespace */

/* MFCreateTranscodeProfile (documented) */
static WINAPI HRESULT tt_MFCreateTranscodeProfile(IMFTranscodeProfile_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    IMFTranscodeProfile_ *p = new (std::nothrow) TranscodeProfile;
    if (!p) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &p, sizeof(p))) { p->Release(); return E_POINTER; }
    return S_OK;
}
/* MFCreateTranscodeSinkActivate (documented): configured through IMFTranscodeSinkInfoProvider */
static WINAPI HRESULT tt_MFCreateTranscodeSinkActivate(IMFActivate_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    IMFActivate_ *p = new (std::nothrow) TranscodeSinkActivate;
    if (!p) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &p, sizeof(p))) { p->Release(); return E_POINTER; }
    return S_OK;
}
/* MFCreateWMAEncoderActivate / MFCreateWMVEncoderActivate (documented, mfidl.h): encoders for `type` */
static HRESULT create_encoder_activate(IMFMediaType_ *type, IPropertyStore_mfx *props, IMFActivate_ **out, bool video)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!type || !tt_probe_com_iface(type, 11, true)) return E_INVALIDARG;
    if (props && !tt_probe_com_iface(props, 6, true)) return E_INVALIDARG;
    GUID major = {};
    HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &major); });
    if (ghr < 0 || !guid_eq(major, video ? MFMediaType_Video : MFMediaType_Audio))
        return MF_E_INVALIDMEDIATYPE;
    auto *act = new (std::nothrow) EncoderActivate(type, props, video);
    if (!act) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<IMFActivate_ *>(act));
}
static WINAPI HRESULT tt_MFCreateWMAEncoderActivate(IMFMediaType_ *type, IPropertyStore_mfx *props, IMFActivate_ **out)
{
    return create_encoder_activate(type, props, out, false);
}
static WINAPI HRESULT tt_MFCreateWMVEncoderActivate(IMFMediaType_ *type, IPropertyStore_mfx *props, IMFActivate_ **out)
{
    return create_encoder_activate(type, props, out, true);
}
/* MFCreateDeviceSourceActivate (documented) */
static WINAPI HRESULT tt_MFCreateDeviceSourceActivate(IMFAttributes_ *attrs, IMFActivate_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!attrs || !tt_probe_com_iface(attrs, 33, true)) return E_INVALIDARG;
    DeviceSourceActivate *a = new (std::nothrow) DeviceSourceActivate;
    if (!a) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(a, [](void *p) { static_cast<DeviceSourceActivate *>(p)->Release(); });
    HRESULT hr;
    { tt::AppCall app; hr = attrs->CopyAllItems(a); }
    if (hr < 0) return hr;
    if (!mfx_poke_ptr(out, static_cast<IMFActivate_ *>(a))) return E_POINTER;
    refs.give(a);
    return S_OK;
}

/* Shared helper for MFCreateTranscodeTopology and MFCreateTranscodeTopologyFromByteStream */
static HRESULT build_transcode_topology(IMFMediaSource_ *src, TranscodeSinkActivate *act,
                                        IMFTranscodeProfile_ *profile, IMFTopology_ **out)
{
    typedef HRESULT (WINAPI *topo_t)(IMFTopology_ **);
    typedef HRESULT (WINAPI *node_t)(DWORD, IMFTopologyNode_ **);
    const topo_t create_topo = (topo_t)tt_mfx_fn("mf", "MFCreateTopology");
    const node_t create_node = (node_t)tt_mfx_fn("mf", "MFCreateTopologyNode");
    if (!create_topo || !create_node) return E_FAIL;
    tt::CallRefs refs;
    auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
    TranscodeTargets t;
    HRESULT hr = read_targets(profile, &t);
    if (hr < 0) return hr;
    if (t.video) hold_c(t.video);
    if (t.audio) hold_c(t.audio);
    hr = act->set_profile(profile);
    IMFPresentationDescriptor_ *pd = nullptr;
    IMFTopology_ *topo = nullptr;
    if (hr >= 0) { tt::AppCall app; hr = src->CreatePresentationDescriptor(&pd); if (hr < 0) pd = nullptr; }
    if (pd) hold_c(pd);
    if (hr >= 0 && (!pd || !tt_probe_com_iface(pd, 38, true))) hr = E_UNEXPECTED_;
    if (hr >= 0) hr = create_topo(&topo);
    if (topo) hold_c(topo);
    DWORD n = 0;
    if (hr >= 0) { tt::AppCall app; hr = pd->GetStreamDescriptorCount(&n); }
    bool have_audio = false, have_video = false;
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        BOOL selected = FALSE;
        IMFStreamDescriptor_ *sd = nullptr;
        IMFMediaTypeHandler_ *h = nullptr;
        GUID major = {};
        { tt::AppCall app; hr = pd->GetStreamDescriptorByIndex(i, &selected, &sd); }
        if (hr < 0) sd = nullptr;
        else {
            if (sd) hold_c(sd);
            if (!sd || !tt_probe_com_iface(sd, 35, true)) hr = E_UNEXPECTED_;
        }
        if (hr >= 0) { tt::AppCall app; hr = sd->GetMediaTypeHandler(&h); if (hr < 0) h = nullptr; else if (h) hold_c(h); }
        if (hr >= 0 && h) {
            if (!tt_probe_com_iface(h, 9, true)) hr = E_UNEXPECTED_;
            else { tt::AppCall app; hr = h->GetMajorType(&major); }
        }
        bool audio = guid_eq(major, MFMediaType_Audio) && t.audio && !have_audio;
        bool video = guid_eq(major, MFMediaType_Video) && t.video && !have_video;
        if (hr >= 0 && !audio && !video) { tt::AppCall app; hr = pd->DeselectStream(i); }
        else if (hr >= 0) {
            IMFTopologyNode_ *srcn = nullptr, *outn = nullptr;
            { tt::AppCall app; hr = pd->SelectStream(i); }
            if (hr >= 0) hr = create_node(MF_TOPOLOGY_SOURCESTREAM_NODE, &srcn);
            if (srcn) hold_c(srcn);
            if (hr >= 0) hr = srcn->SetUnknown(MF_TOPONODE_SOURCE, src);
            if (hr >= 0) hr = srcn->SetUnknown(MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd);
            if (hr >= 0) hr = srcn->SetUnknown(MF_TOPONODE_STREAM_DESCRIPTOR, sd);
            if (hr >= 0) hr = create_node(MF_TOPOLOGY_OUTPUT_NODE, &outn);
            if (outn) hold_c(outn);
            if (hr >= 0) hr = outn->SetObject(static_cast<IMFActivate_ *>(act));
            if (hr >= 0) hr = outn->SetUINT32(MF_TOPONODE_STREAMID, audio ? t.audio_id() : t.video_id());
            if (hr >= 0) hr = outn->SetInputPrefType(0, audio ? t.audio : t.video);
            if (hr >= 0) hr = topo->AddNode(srcn);
            if (hr >= 0) hr = topo->AddNode(outn);
            if (hr >= 0) hr = srcn->ConnectOutput(0, outn, 0);
            if (outn) refs.undo(outn);
            if (srcn) refs.undo(srcn);
            (audio ? have_audio : have_video) = true;
        }
        if (h) refs.undo(h);
        if (sd) refs.undo(sd);
    }
    if (hr >= 0 && !have_audio && !have_video) hr = MF_E_TRANSCODE_PROFILE_NO_MATCHING_STREAMS_;
    t.video = nullptr;
    t.audio = nullptr;
    if (hr < 0) return hr;
    if (!tt_poke(out, topo)) return E_POINTER;
    refs.give(topo);
    return S_OK;
}

/* MFCreateTranscodeTopology (documented): a source node per stream of `src` the profile has a stream type
 * for (the first audio and the first video stream), each connected to the transcode sink activate on
 * `path`; the topology loader resolves the decoders and encoders in between */
static WINAPI HRESULT tt_MFCreateTranscodeTopology(IMFMediaSource_ *src, const WCHAR *path, IMFTranscodeProfile_ *profile, IMFTopology_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (!src || !path || !profile) return E_INVALIDARG;
    if (!tt_probe_com_iface(src, 10, true) || !tt_probe_com_iface(profile, 9, true)) return E_INVALIDARG;
    TranscodeSinkActivate *act = new (std::nothrow) TranscodeSinkActivate;
    if (!act) return E_OUTOFMEMORY;
    HRESULT hr = act->set_file(path);
    if (hr >= 0) hr = build_transcode_topology(src, act, profile, out);
    act->Release();
    return hr;
}

/* ================================================================== mf.dll: the aggregate source */

namespace {
class AggregateSource;
/* listens to one member source's events for the aggregate; `owner_` is weak (cleared under lock_ before
 * the aggregate goes away), so member sources never keep the aggregate alive */
class Relay final : public tt::Com<Relay, IMFAsyncCallback_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    AggregateSource *owner_;
    IMFMediaSource_ *src_;
public:
    Relay(AggregateSource *owner, IMFMediaSource_ *src) : owner_(owner), src_(src) { tt::com_addref_safe(src_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Relay *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        if (IMFMediaSource_ *s = self->src_) {
            self->src_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
        }
        cont.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Relay *p) { destroy(p); }
    ~Relay() { src_ = nullptr; pthread_mutex_destroy(&lock_); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    void detach() { tt::SysvScopedLock l(lock_); owner_ = nullptr; }
    HRESULT arm() { tt::AppCall app; return src_->BeginGetEvent(this, nullptr); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) override { (void)flags; (void)queue; return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};

class AggregateSource final : public EventGen<AggregateSource, IMFMediaSource_> {
    struct Member {
        GuestObjRef<IMFMediaSource_> *src;
        GuestObjRef<IMFPresentationDescriptor_> *pd;
        DWORD first, count;
        Relay *relay;
        bool active;
    };
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Member> members_;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    bool shut_ = false;
    unsigned expected_ = 0, counts_[4] = {};   /* started/seeked, paused, stopped, end of presentation */

    static int state_slot(MediaEventType t)
    {
        switch (t) {
        case MESourceStarted: case MESourceSeeked: return 0;
        case MESourcePaused: return 1;
        case MESourceStopped: return 2;
        case MEEndOfPresentation: return 3;
        }
        return -1;
    }
    /* the active members (atomic GuestObjRef grabs, zero guest calls under lock_) */
    HRESULT snapshot(bool only_active, std::vector<Member> &v)
    {
        tt::SysvScopedLock l(lock_);
        if (shut_) return MF_E_SHUTDOWN;
        for (Member &m : members_) {
            if (only_active && !m.active) continue;
            if (!tt::try_vec_grow(v, v.size() + 1)) { release_snapshot(v); v.clear(); return E_OUTOFMEMORY; }
            m.src->grab(); m.pd->grab();
            v.push_back(m);
        }
        return S_OK;
    }
    static void release_snapshot(std::vector<Member> &v) { for (Member &m : v) { m.src->drop(); m.pd->drop(); } }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AggregateSource *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        while (!self->members_.empty()) {
            Member &x = self->members_.back();
            if (Relay *r = x.relay) {
                x.relay = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                r->detach();
                r->Release();
            }
            if (auto *pd = x.pd) {
                x.pd = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pd->drop();
            }
            if (auto *src = x.src) {
                x.src = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                src->drop();
            }
            self->members_.pop_back();
        }
        if (IMFPresentationDescriptor_ *pd = self->pd_) {
            self->pd_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(pd);
        }
        if (IMFMediaEventQueue_ *q = self->queue_) {
            self->queue_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            q->Shutdown();
            q->Release();
        }
        cont.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(AggregateSource *p) { destroy(p); }
    ~AggregateSource()
    {
        members_.clear();
        pd_ = nullptr;
        queue_ = nullptr;
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
    }
    HRESULT init(IMFCollection_ *sources)
    {
        if (!tt_probe_com_iface(sources, 5, true)) return E_INVALIDARG;
        DWORD n = 0;
        HRESULT hr;
        { tt::AppCall app; hr = sources->GetElementCount(&n); }
        if (hr >= 0 && !n) hr = E_INVALIDARG;
        tt::CallRefs refs;
        auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
        struct InitBufs {
            std::vector<IMFStreamDescriptor_ *> sds;
            std::vector<uint8_t> selected;
        };
        auto *bufs = new (std::nothrow) InitBufs();
        if (!bufs) return E_OUTOFMEMORY;
        refs.hold(bufs, [](void *q) { delete static_cast<InitBufs *>(q); });
        ULONGLONG duration = 0;
        bool have_duration = false;
        for (DWORD i = 0; i < n && hr >= 0; i++) {
            tt::IUnknown *e = nullptr;
            IMFMediaSource_ *raw_src = nullptr;
            IMFPresentationDescriptor_ *raw_pd = nullptr;
            Member m = {};
            { tt::AppCall app; hr = sources->GetElement(i, &e); }
            if (hr < 0) {
                e = nullptr;
            } else {
                if (e) hold_c(e);
                HRESULT qhr = E_INVALIDARG;
                if (e && tt_probe_com_iface(e, 3, true)) qhr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return e->QueryInterface(g, (void **)&raw_src); });
                if (qhr < 0) { raw_src = nullptr; hr = E_INVALIDARG; }
                else {
                    if (raw_src) hold_c(raw_src);
                    if (!raw_src || !tt_probe_com_iface(raw_src, 13, true)) hr = E_INVALIDARG;
                }
                if (e) refs.undo(e);
            }
            if (hr >= 0) { tt::AppCall app; hr = raw_src->CreatePresentationDescriptor(&raw_pd); if (hr < 0) raw_pd = nullptr; else if (raw_pd) hold_c(raw_pd); }
            if (hr >= 0 && (!raw_pd || !tt_probe_com_iface(raw_pd, 37, true))) hr = E_UNEXPECTED_;
            if (hr >= 0) { tt::AppCall app; hr = raw_pd->GetStreamDescriptorCount(&m.count); }
            m.first = (DWORD)bufs->sds.size();
            for (DWORD j = 0; j < m.count && hr >= 0; j++) {
                BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
                { tt::AppCall app; hr = raw_pd->GetStreamDescriptorByIndex(j, &sel, &sd); }
                if (hr >= 0 && sd) hold_c(sd);
                if (hr >= 0 && (!sd || !tt_probe_com_iface(sd, 3, true))) { if (sd) refs.undo(sd); hr = E_UNEXPECTED_; }
                if (hr >= 0) {
                    if (!tt::try_vec_grow(bufs->sds, bufs->sds.size() + 1) ||
                        !tt::try_vec_grow(bufs->selected, bufs->selected.size() + 1)) {
                        hr = E_OUTOFMEMORY;
                    } else {
                        bufs->sds.push_back(sd);
                        bufs->selected.push_back(sel != FALSE ? 1 : 0);
                    }
                }
            }
            ULONGLONG d = 0;
            if (hr >= 0) {
                HRESULT dhr = with_sg(MF_PD_DURATION, [&](const GUID &g) { tt::AppCall app; return raw_pd->GetUINT64(g, &d); });
                if (dhr >= 0) { have_duration = true; if (d > duration) duration = d; }
            }
            if (hr >= 0) {
                m.relay = new (std::nothrow) Relay(this, raw_src);
                if (!m.relay) hr = E_OUTOFMEMORY;
            }
            if (hr >= 0) {
                m.src = new (std::nothrow) GuestObjRef<IMFMediaSource_>(raw_src);
                m.pd = new (std::nothrow) GuestObjRef<IMFPresentationDescriptor_>(raw_pd);
                if (!m.src || !m.pd) {
                    if (m.src) { refs.give(raw_src); m.src->drop(); m.src = nullptr; raw_src = nullptr; }
                    if (m.pd) { refs.give(raw_pd); m.pd->drop(); m.pd = nullptr; raw_pd = nullptr; }
                    m.relay->Release(); m.relay = nullptr;
                    hr = E_OUTOFMEMORY;
                } else {
                    refs.give(raw_pd);
                    refs.give(raw_src);
                }
            }
            if (hr < 0) break;
            if (!tt::try_vec_grow(members_, members_.size() + 1)) {
                m.relay->Release();
                m.src->drop();
                m.pd->drop();
                hr = E_OUTOFMEMORY;
                break;
            }
            members_.push_back(m);
        }
        if (hr >= 0) hr = tt_mf_create_presentation_descriptor((DWORD)bufs->sds.size(), bufs->sds.data(), &pd_);
        for (size_t i = 0; i < bufs->selected.size() && hr >= 0; i++)
            hr = bufs->selected[i] ? pd_->SelectStream((DWORD)i) : pd_->DeselectStream((DWORD)i);
        if (hr >= 0 && have_duration) pd_->SetUINT64(MF_PD_DURATION, duration);
        for (Member &m : members_) if (hr >= 0) hr = m.relay->arm();
        return hr;
    }
    /* called under Relay::lock_: pure internal state update, returns AddRef'd internal queue_ if forwarding */
    IMFMediaEventQueue_ *should_forward(MediaEventType type)
    {
        int slot = state_slot(type);
        IMFMediaEventQueue_ *q = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shut_) return nullptr;
            if (slot >= 0) {
                if (++counts_[slot] < expected_) return nullptr;
                counts_[slot] = 0;
            }
            q = queue_;   /* immutable for AggregateSource's lifetime */
        }
        if (q) q->AddRef();
        return q;
    }
    static void hold_snap(tt::CallRefs &refs, const std::vector<Member> &v, bool with_relay = false)
    {
        for (const Member &m : v) {
            if (m.src) refs.hold(m.src, [](void *q) { static_cast<GuestObjRef<IMFMediaSource_> *>(q)->drop(); });
            if (m.pd) refs.hold(m.pd, [](void *q) { static_cast<GuestObjRef<IMFPresentationDescriptor_> *>(q)->drop(); });
            if (with_relay && m.relay) refs.hold(m.relay, [](void *q) { static_cast<Relay *>(q)->Release(); });
        }
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof *caps)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        tt::BoxVec<Member> vb;
        if (!vb.v) return E_OUTOFMEMORY;
        HRESULT hr = snapshot(false, *vb.v);
        hold_snap(refs, *vb.v);
        DWORD any = 0, all = ~0u;
        for (Member &m : *vb.v) {
            DWORD c = 0;
            HRESULT chr;
            { tt::AppCall app; chr = m.src->ptr->GetCharacteristics(&c); }
            if (chr < 0) c = 0;
            any |= c; all &= c;
        }
        if (hr < 0) return hr;
        /* live if any member is; seekable/pausable only if all are */
        DWORD out_caps = (any & ~(DWORD)0x6) | (all & 0x6);
        if (!tt_poke(caps, out_caps)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IMFPresentationDescriptor_ *pd;
        {
            tt::ScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            pd = pd_;   /* immutable for AggregateSource's lifetime */
        }
        IMFPresentationDescriptor_ *clone = nullptr;
        HRESULT hr = pd->Clone(&clone);
        if (hr < 0) return hr;
        return tt::com_publish_owned(out, clone);
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) override
    {
        if (!pd) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        tt::BoxVec<Member> vb;
        tt::BoxVec<uint8_t> active_b;
        if (!vb.v || !active_b.v) return E_OUTOFMEMORY;
        HRESULT hr = snapshot(false, *vb.v);
        hold_snap(refs, *vb.v);
        auto &v = *vb.v;
        auto &active = *active_b.v;
        if (hr >= 0 && !v.empty()) {
            if (!tt::try_vec_grow(active, v.size())) hr = E_OUTOFMEMORY;
            else active.assign(v.size(), 0);
        }
        DWORD total = 0;
        if (hr >= 0 && !tt_probe_com_iface(pd, 35, true)) hr = E_INVALIDARG;
        if (hr >= 0) { tt::AppCall app; hr = pd->GetStreamDescriptorCount(&total); }
        DWORD want = v.empty() ? 0 : v.back().first + v.back().count;
        if (hr >= 0 && total != want) hr = E_INVALIDARG;
        for (size_t i = 0; i < v.size() && hr >= 0; i++) {
            for (DWORD j = 0; j < v[i].count && hr >= 0; j++) {
                BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
                { tt::AppCall app; hr = pd->GetStreamDescriptorByIndex(v[i].first + j, &sel, &sd); }
                if (hr >= 0) tt::com_release_safe(sd);
                if (hr >= 0) { tt::AppCall app; hr = sel ? v[i].pd->ptr->SelectStream(j) : v[i].pd->ptr->DeselectStream(j); }
                if (sel) active[i] = 1;
            }
        }
        unsigned n_active = 0;
        for (uint8_t a : active) n_active += a ? 1u : 0u;
        if (hr >= 0 && !n_active) hr = E_INVALIDARG;
        if (hr >= 0) {
            tt::SysvScopedLock l(lock_);
            if (shut_) hr = MF_E_SHUTDOWN;
            else {
                for (size_t i = 0; i < members_.size() && i < active.size(); i++) members_[i].active = active[i] != 0;
                expected_ = n_active;
                memset(counts_, 0, sizeof counts_);
            }
        }
        for (size_t i = 0; i < v.size() && hr >= 0; i++)
            if (active[i]) { tt::AppCall app; hr = v[i].src->ptr->Start(v[i].pd->ptr, format, pos); }
        return hr;
    }
    HRESULT for_active(HRESULT (WINAPI IMFMediaSource_::*op)(), int slot)
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        tt::BoxVec<Member> vb;
        if (!vb.v) return E_OUTOFMEMORY;
        HRESULT hr = snapshot(true, *vb.v);
        hold_snap(refs, *vb.v);
        if (hr >= 0) {
            tt::SysvScopedLock l(lock_);
            if (shut_) hr = MF_E_SHUTDOWN;
            else {
                expected_ = (unsigned)vb.v->size();
                if (slot >= 0 && slot < 4) counts_[slot] = 0;
            }
        }
        for (Member &m : *vb.v) if (hr >= 0) { tt::AppCall app; hr = (m.src->ptr->*op)(); }
        return hr;
    }
    HRESULT WINAPI Stop() override { return for_active(&IMFMediaSource_::Stop, 2); }
    HRESULT WINAPI Pause() override { return for_active(&IMFMediaSource_::Pause, 1); }
    HRESULT WINAPI Shutdown() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        tt::BoxVec<Member> mb;
        if (!mb.v) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            shut_ = true;
            mb.v->swap(members_);
        }
        hold_snap(refs, *mb.v, true);
        for (Member &x : *mb.v) if (x.relay) x.relay->detach();
        for (Member &x : *mb.v) { tt::AppCall app; x.src->ptr->Shutdown(); }
        if (queue_) queue_->Shutdown();
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP Relay::Invoke(IMFAsyncResult_ *r)
{
    if (!r || !tt_probe_com_iface(r, 3, true)) return E_INVALIDARG;
    IMFMediaEvent_ *ev = nullptr;
    HRESULT ehr;
    { tt::AppCall app; ehr = src_->EndGetEvent(r, &ev); }
    if (ehr < 0 || !ev) return S_OK;   /* the member shut down: stop listening */
    if (!tt_probe_com_iface(ev, 34, true)) { tt::com_release_safe(ev); return S_OK; }
    MediaEventType type = 0;
    { tt::AppCall app; ev->GetType(&type); }   /* guest event call strictly outside Relay::lock_ */
    bool live = false;
    IMFMediaEventQueue_ *q = nullptr;
    {
        tt::ScopedLock l(lock_);
        live = owner_ != nullptr;
        if (live) q = owner_->should_forward(type);
    }
    if (q) {
        q->QueueEvent(ev);   /* unlocked: guest ev->AddRef() and consumer dispatch cannot deadlock */
        q->Release();
    }
    tt::com_release_safe(ev);
    if (live) arm();
    return S_OK;
}
}   /* namespace */

/* MFCreateAggregateSource (documented): one source over the streams of every source in the collection */
static WINAPI HRESULT tt_MFCreateAggregateSource(IMFCollection_ *sources, IMFMediaSource_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!sources) return E_POINTER;
    if (!tt_probe_com_iface(sources, 5, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    AggregateSource *s = new (std::nothrow) AggregateSource;
    if (!s) return E_OUTOFMEMORY;
    refs.hold(s, [](void *q) { static_cast<AggregateSource *>(q)->Release(); });
    HRESULT hr = s->init(sources);
    if (hr < 0) return hr;   /* do not shut down caller's valid member sources */
    if (!tt_poke(out, static_cast<IMFMediaSource_ *>(s))) return E_POINTER;
    refs.give(s);
    return S_OK;
}

/* ================================================================== mf.dll: network credentials and proxies */

TT_GUID(IID_IMFNetCredential, 0x5b87ef6a, 0x7ed8, 0x434f, 0xba, 0x0e, 0x18, 0x4f, 0xac, 0x16, 0x28, 0xd1);
TT_GUID(IID_IMFNetCredentialCache, 0x5b87ef6c, 0x7ed8, 0x434f, 0xba, 0x0e, 0x18, 0x4f, 0xac, 0x16, 0x28, 0xd1);
TT_GUID(IID_IMFNetProxyLocator, 0xe9cd0383, 0xa268, 0x4bb4, 0x82, 0xde, 0x65, 0x8d, 0x53, 0x57, 0x4d, 0x41);
struct IMFNetCredential_ : tt::IUnknown {
    virtual HRESULT WINAPI SetUser(BYTE *data, DWORD cb, BOOL encrypted) = 0;
    virtual HRESULT WINAPI SetPassword(BYTE *data, DWORD cb, BOOL encrypted) = 0;
    virtual HRESULT WINAPI GetUser(BYTE *data, DWORD *cb, BOOL encrypt) = 0;
    virtual HRESULT WINAPI GetPassword(BYTE *data, DWORD *cb, BOOL encrypt) = 0;
    virtual HRESULT WINAPI LoggedOnUser(BOOL *logged_on) = 0;
};
struct IMFNetCredentialCache_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCredential(const WCHAR *url, const WCHAR *realm, DWORD auth_flags, IMFNetCredential_ **cred, DWORD *requirements) = 0;
    virtual HRESULT WINAPI SetGood(IMFNetCredential_ *cred, BOOL good) = 0;
    virtual HRESULT WINAPI SetUserOptions(IMFNetCredential_ *cred, DWORD options) = 0;
};
struct IMFNetProxyLocator_ : tt::IUnknown {
    virtual HRESULT WINAPI FindFirstProxy(const WCHAR *host, const WCHAR *url, BOOL reserved) = 0;
    virtual HRESULT WINAPI FindNextProxy() = 0;
    virtual HRESULT WINAPI RegisterProxyResult(HRESULT hr) = 0;
    virtual HRESULT WINAPI GetCurrentProxy(WCHAR *buf, DWORD *cch) = 0;
    virtual HRESULT WINAPI Clone(IMFNetProxyLocator_ **out) = 0;
};

namespace {
constexpr DWORD REQUIRE_PROMPT = 1, REQUIRE_SAVE_SELECTED = 2, AUTH_LOGGED_ON_USER = 4, CRED_OPT_SAVE = 1;

/* a user name and password as the application handed them over (Windows keeps them DPAPI-encrypted when
 * asked; Titania keeps the bytes and returns them as stored) */
class NetCredential final : public tt::Com<NetCredential, IMFNetCredential_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::TryBuf user_, password_;
    bool have_user_ = false, have_password_ = false, logged_on_ = false;
    HRESULT set(tt::TryBuf &field, bool &have, const BYTE *data, DWORD cb)
    {
        if (cb && (!data || !tt_mem_readable(data, cb))) return E_INVALIDARG;
        tt::TryBuf tmp;
        if (cb) {
            if (!tmp.resize(cb)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(tmp.data(), data, cb)) return E_INVALIDARG;
        }
        tt::SysvScopedLock l(lock_);
        field.swap(tmp);
        have = true;
        return S_OK;
    }
    HRESULT get(const tt::TryBuf &field, BYTE *data, DWORD *cb)
    {
        if (!cb) return E_POINTER;
        DWORD cap = 0;
        if (!tt_mem_writable(cb, sizeof *cb) || !tt_peek_copy(&cap, cb, sizeof cap)) return E_INVALIDARG;
        tt::TryBuf snap;
        {
            tt::SysvScopedLock l(lock_);
            if (field.size() && !snap.append(field.data(), field.size())) return E_OUTOFMEMORY;
        }
        DWORD need = (DWORD)snap.size();
        if (!data) return tt_poke_copy(cb, &need, sizeof need) ? S_OK : E_INVALIDARG;
        if (cap < need) return tt_poke_copy(cb, &need, sizeof need) ? E_NOT_SUFFICIENT_BUFFER : E_INVALIDARG;
        if (need && (!tt_mem_writable(data, need) || !tt_poke_copy(data, snap.data(), need))) return E_INVALIDARG;
        return tt_poke_copy(cb, &need, sizeof need) ? S_OK : E_INVALIDARG;
    }
public:
    ~NetCredential() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFNetCredential }); }
    HRESULT WINAPI SetUser(BYTE *data, DWORD cb, BOOL) override { return set(user_, have_user_, data, cb); }
    HRESULT WINAPI SetPassword(BYTE *data, DWORD cb, BOOL) override { return set(password_, have_password_, data, cb); }
    HRESULT WINAPI GetUser(BYTE *data, DWORD *cb, BOOL) override { return get(user_, data, cb); }
    HRESULT WINAPI GetPassword(BYTE *data, DWORD *cb, BOOL) override { return get(password_, data, cb); }
    HRESULT WINAPI LoggedOnUser(BOOL *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        BOOL v;
        { tt::ScopedLock l(lock_); v = logged_on_ && !have_user_; }
        if (!tt_poke(out, v)) return E_POINTER;
        return S_OK;
    }
    void set_logged_on(bool v) { tt::SysvScopedLock l(lock_); logged_on_ = v; }
    DWORD requirements(DWORD options)
    {
        tt::SysvScopedLock l(lock_);
        DWORD r = (options & CRED_OPT_SAVE) ? REQUIRE_SAVE_SELECTED : 0;
        if (logged_on_ && !have_user_) return r;
        if (!have_user_ || !have_password_) r |= REQUIRE_PROMPT;
        return r;
    }
    void forget()
    {
        tt::SysvScopedLock l(lock_);
        user_ = tt::TryBuf(); password_ = tt::TryBuf();
        have_user_ = have_password_ = false;
    }
};

/* credentials by (URL, realm), compared case-insensitively */
class CredentialCache final : public tt::Com<CredentialCache, IMFNetCredentialCache_> {
    LONG own_refs_ = 1;
    struct Entry { std::u16string url, realm; NetCredential *cred; DWORD options; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> entries_;
    static bool read_lower(const WCHAR *s, std::u16string *out, bool *oom = nullptr)
    {
        if (oom) *oom = false;
        out->clear();
        if (!s) return true;
        if (!tt_peek_guest_wstr(s, *out, false, oom)) return false;
        for (char16_t &c : *out) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        return true;
    }
    Entry *find(IMFNetCredential_ *c) { for (Entry &e : entries_) if (static_cast<IMFNetCredential_ *>(e.cred) == c) return &e; return nullptr; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CredentialCache *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->entries_.empty()) {
            NetCredential *c = self->entries_.back().cred;
            self->entries_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (c) c->Release();
        }
        retry.end();
        delete self;
    }
public:
    ~CredentialCache() { pthread_mutex_destroy(&lock_); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFNetCredentialCache }); }
    HRESULT WINAPI GetCredential(const WCHAR *url, const WCHAR *realm, DWORD flags, IMFNetCredential_ **cred, DWORD *req) override
    {
        if (!url || !cred || !req) return E_POINTER;
        if (!tt_mem_writable(cred, sizeof *cred) || !tt_mem_writable(req, sizeof *req)) return E_INVALIDARG;
        if (!zero_out(cred)) return E_INVALIDARG;
        std::u16string u, r;
        bool oom = false;
        if (!read_lower(url, &u, &oom) || !read_lower(realm, &r, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        NetCredential *c = nullptr;
        DWORD opts = 0;
        {
            tt::SysvScopedLock l(lock_);
            for (Entry &e : entries_) if (e.url == u && e.realm == r) { c = e.cred; opts = e.options; break; }
            if (!c) {
                if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) return E_OUTOFMEMORY;
                c = new (std::nothrow) NetCredential;
                if (!c) return E_OUTOFMEMORY;
                entries_.push_back({ std::move(u), std::move(r), c, 0 });
            }
        }
        /* entries_ never erases while CredentialCache lives, so c stays alive outside lock_ */
        c->AddRef();
        if (flags & AUTH_LOGGED_ON_USER) c->set_logged_on(true);
        DWORD rval = c->requirements(opts);
        if (!mfx_poke_u32(req, rval) || !mfx_poke_ptr(cred, static_cast<IMFNetCredential_ *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetGood(IMFNetCredential_ *cred, BOOL good) override
    {
        if (!cred) return E_POINTER;
        NetCredential *bad = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            Entry *e = find(cred);
            if (!e) return E_INVALIDARG;
            if (!good) bad = e->cred;
        }
        if (bad) bad->forget();   /* a rejected credential is asked for again */
        return S_OK;
    }
    HRESULT WINAPI SetUserOptions(IMFNetCredential_ *cred, DWORD options) override
    {
        if (!cred) return E_POINTER;
        tt::ScopedLock l(lock_);
        Entry *e = find(cred);
        if (!e) return E_INVALIDARG;
        e->options = options;
        return S_OK;
    }
};

/* the proxies to try for a protocol: the Internet Settings proxy (HKCU "...\Internet Settings" ProxyEnable,
 * ProxyServer "host:port" or "http=host:port;https=..."), then a direct connection ("") */
class ProxyLocator final : public tt::Com<ProxyLocator, IMFNetProxyLocator_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string protocol_;
    std::vector<std::u16string> list_;
    size_t current_ = 0;
    HRESULT last_result_ = S_OK;
    bool configured_proxy(std::u16string *out)
    {
        out->clear();
        static const WCHAR *const key = (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        if (!reg_get_value()) return true;
        DWORD enable = 0, cb = sizeof enable;
        if (reg_get_value()(HKCU_, key, (const WCHAR *)u"ProxyEnable", RRF_RT_REG_DWORD_, nullptr, &enable, &cb) || !enable) return true;
        WCHAR buf[1024];
        cb = sizeof buf;
        if (reg_get_value()(HKCU_, key, (const WCHAR *)u"ProxyServer", RRF_RT_REG_SZ_, nullptr, buf, &cb)) return true;
        buf[1023] = 0;
        size_t len = 0;
        while (len < 1023 && buf[len]) len++;
        const char16_t *s = (const char16_t *)buf;
        size_t gen_pos = 0, gen_len = 0;
        size_t pos = 0;
        while (pos <= len) {   /* "proto=host:port" entries separated by ';', or one generic proxy */
            size_t end = pos;
            while (end < len && s[end] != u';') end++;
            size_t eq = pos;
            while (eq < end && s[eq] != u'=') eq++;
            if (eq == end) {
                if (!gen_len && end > pos) { gen_pos = pos; gen_len = end - pos; }
            } else {
                size_t plen = eq - pos;
                if (plen == protocol_.size()) {
                    bool match = true;
                    for (size_t i = 0; i < plen; i++) {
                        char16_t c = s[pos + i];
                        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
                        if (c != protocol_[i]) { match = false; break; }
                    }
                    if (match) {
                        size_t vlen = end - (eq + 1);
                        if (!tt::try_str_reserve(*out, vlen)) return false;
                        out->assign(s + eq + 1, vlen);
                        return true;
                    }
                }
            }
            pos = end + 1;
        }
        if (gen_len) {
            if (!tt::try_str_reserve(*out, gen_len)) return false;
            out->assign(s + gen_pos, gen_len);
        }
        return true;
    }
public:
    explicit ProxyLocator(std::u16string protocol) : protocol_(std::move(protocol)) {}
    ~ProxyLocator() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFNetProxyLocator }); }
    HRESULT WINAPI FindFirstProxy(const WCHAR *host, const WCHAR *url, BOOL) override
    {
        (void)url;
        if (!host) return E_POINTER;
        std::u16string proxy;
        if (!configured_proxy(&proxy)) return E_OUTOFMEMORY;
        std::vector<std::u16string> next;
        if (!tt::try_vec_grow(next, proxy.empty() ? 1u : 2u)) return E_OUTOFMEMORY;
        if (!proxy.empty()) next.push_back(std::move(proxy));
        next.emplace_back();
        std::vector<std::u16string> old;
        {
            tt::SysvScopedLock l(lock_);
            list_.swap(next);
            old.swap(next);
            current_ = 0;
        }
        return S_OK;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT find_next_proxy_impl()
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
        if (list_.empty() || current_ + 1 >= list_.size()) return E_NO_MORE_ITEMS_;
        current_++;
        return S_OK;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT register_proxy_result_impl(HRESULT hr)
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
        last_result_ = hr;
        return S_OK;
    }
    HRESULT WINAPI FindNextProxy() override { return find_next_proxy_impl<false>(); }
    HRESULT WINAPI RegisterProxyResult(HRESULT hr) override { return register_proxy_result_impl<false>(hr); }
    HRESULT WINAPI GetCurrentProxy(WCHAR *buf, DWORD *cch) override
    {
        if (!cch) return E_POINTER;
        DWORD cap = 0;
        if (!tt_mem_writable(cch, sizeof *cch) || !tt_probe_peek_copy(&cap, cch, sizeof cap)) return E_INVALIDARG;
        std::u16string p;
        {
            tt::SysvScopedLock l(lock_);
            if (list_.empty()) return MF_E_INVALIDREQUEST;   /* FindFirstProxy first */
            if (!tt::try_str_reserve(p, list_[current_].size())) return E_OUTOFMEMORY;
            p = list_[current_];
        }
        DWORD need = (DWORD)p.size() + 1;
        if (!buf || cap < need) {
            if (!tt_probe_poke_copy(cch, &need, sizeof need)) return E_INVALIDARG;
            return E_NOT_SUFFICIENT_BUFFER;
        }
        if (!tt_probe_poke_copy(buf, p.c_str(), (size_t)need * sizeof(WCHAR))) return E_INVALIDARG;
        if (!tt_probe_poke_copy(cch, &need, sizeof need)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Clone(IMFNetProxyLocator_ **out) override
    {
        IMFNetProxyLocator_ *nullp = nullptr;
        if (!out || !tt_probe_poke_copy(out, &nullp, sizeof(nullp))) return E_POINTER;
        ProxyLocator *c = new (std::nothrow) ProxyLocator(protocol_);
        if (!c) return E_OUTOFMEMORY;
        bool ok = true;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(c->list_, list_.size())) {
                ok = false;
            } else {
                for (const auto &s : list_) {
                    std::u16string sc;
                    if (!tt::try_str_reserve(sc, s.size())) { ok = false; break; }
                    sc.assign(s);
                    c->list_.push_back(std::move(sc));
                }
            }
            c->current_ = current_;
        }
        if (!ok) { c->Release(); return E_OUTOFMEMORY; }
        IMFNetProxyLocator_ *res = static_cast<IMFNetProxyLocator_ *>(c);
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};
}   /* namespace */

/* MFCreateCredentialCache (documented) */
static WINAPI HRESULT tt_MFCreateCredentialCache(IMFNetCredentialCache_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    auto *obj = new (std::nothrow) CredentialCache;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(out, static_cast<IMFNetCredentialCache_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
/* MFCreateProxyLocator (documented): the configuration store's keys are undocumented and not read */
static WINAPI HRESULT tt_MFCreateProxyLocator(const WCHAR *protocol, IPropertyStore_mfx *config, IMFNetProxyLocator_ **out)
{
    (void)config;
    if (!protocol || !out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (IMFNetProxyLocator_ *)nullptr)) return E_POINTER;
    std::u16string p;
    if (!tt_read_guest_wstr(protocol, p) || p.empty()) return E_INVALIDARG;
    for (char16_t &ch : p) if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch + 32);
    auto *obj = new (std::nothrow) ProxyLocator(std::move(p));
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(out, static_cast<IMFNetProxyLocator_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== mf.dll: PMP (no protected process on Titania) */

TT_GUID(IID_IMFPMPServer, 0x994e23af, 0x1cc2, 0x493c, 0xb9, 0xfa, 0x46, 0xf1, 0xcb, 0x04, 0x0f, 0xa4);
TT_GUID(IID_IMFPMPHost, 0xf70ca1a9, 0xfdc7, 0x4782, 0xb9, 0x94, 0xad, 0xff, 0xb1, 0xc9, 0x86, 0x06);
TT_GUID(IID_IPersistStream_mfx, 0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct IMFPMPServer_ : tt::IUnknown {
    virtual HRESULT WINAPI LockProcess() = 0;
    virtual HRESULT WINAPI UnlockProcess() = 0;
    virtual HRESULT WINAPI CreateObjectByCLSID(const GUID &clsid, const GUID &iid, void **out) = 0;
};
struct IMFPMPHost_ : tt::IUnknown {
    virtual HRESULT WINAPI LockProcess() = 0;
    virtual HRESULT WINAPI UnlockProcess() = 0;
    virtual HRESULT WINAPI CreateObjectByCLSID(const GUID &clsid, IStream_ *init, const GUID &iid, void **out) = 0;
};
struct IPersistStream_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *stm) = 0;
};

namespace {
HRESULT co_create(const GUID &clsid, const GUID &iid, void **out)
{
    return tt_co_create_inproc(clsid, iid, out);
}
/* both PMP objects create in-process; Lock/UnlockProcess count like a COM server's lock */
template <class Derived, class I> class PmpBase : public tt::Com<Derived, I> {
protected:
    LONG locks_ = 0;
public:
    HRESULT WINAPI LockProcess() override { __atomic_add_fetch(&locks_, 1, __ATOMIC_ACQ_REL); return S_OK; }
    HRESULT WINAPI UnlockProcess() override
    {
        LONG cur = __atomic_load_n(&locks_, __ATOMIC_ACQUIRE);
        while (cur > 0 && !__atomic_compare_exchange_n(&locks_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return cur > 0 ? S_OK : E_UNEXPECTED_;
    }
};
class PmpServer final : public PmpBase<PmpServer, IMFPMPServer_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFPMPServer }); }
    HRESULT WINAPI CreateObjectByCLSID(const GUID &clsid, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *pc = tt_refiid_ptr(clsid), *pi = tt_refiid_ptr(iid);
        GUID c_loc = {}, i_loc = {};
        if (!pc || !tt_peek_copy(&c_loc, pc, sizeof(c_loc)) || !pi || !tt_peek_copy(&i_loc, pi, sizeof(i_loc)))
            return E_POINTER;
        void *res = nullptr;
        HRESULT hr = co_create(c_loc, i_loc, &res);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(out, res)) {
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
};
class PmpHost final : public PmpBase<PmpHost, IMFPMPHost_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFPMPHost }); }
    HRESULT WINAPI CreateObjectByCLSID(const GUID &clsid, IStream_ *init, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *pc = tt_refiid_ptr(clsid), *pi = tt_refiid_ptr(iid);
        GUID c_loc = {}, i_loc = {};
        if (!pc || !tt_peek_copy(&c_loc, pc, sizeof(c_loc)) || !pi || !tt_peek_copy(&i_loc, pi, sizeof(i_loc)))
            return E_POINTER;
        if (init && !tt_probe_com_iface(init, 4, true)) return E_INVALIDARG;
        tt::IUnknown *obj = nullptr;
        HRESULT hr = co_create(c_loc, IID_IUnknown, (void **)&obj);
        if (hr < 0 || !obj) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(obj, 3, true)) return E_FAIL;
        tt::UnwindUndo obj_undo(obj, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); });
        if (init) {   /* the object's initialisation data (IPersistStream) */
            IPersistStream_mfx *ps = nullptr;
            hr = with_sg(IID_IPersistStream_mfx, [&](const GUID &g) { tt::AppCall app; return obj->QueryInterface(g, (void **)&ps); });
            if (hr < 0) ps = nullptr;
            if (hr >= 0 && ps) {
                tt::UnwindUndo ps_undo(ps, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((IPersistStream_mfx *)p); });
                if (tt_probe_com_iface(ps, 6, true)) { tt::AppCall app; hr = ps->Load(init); }
                else hr = E_NOINTERFACE;
                ps_undo.end();
                tt::com_release_safe(ps);
            }
        }
        void *res = nullptr;
        if (hr >= 0) { tt::AppCall app; hr = obj->QueryInterface(i_loc, &res); }
        obj_undo.end();
        tt::com_release_safe(obj);
        if (hr >= 0 && !tt::com_poke_ptr_ms(out, res)) {
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
};
}   /* namespace */

/* MFCreatePMPMediaSession (documented): Titania has no protected media path; the session is a regular
 * media session and no enabler is needed (*enabler = NULL) */
static WINAPI TT_NOSP HRESULT tt_MFCreatePMPMediaSession(DWORD flags, IMFAttributes_ *config, IMFMediaSession_ **session, IMFActivate_ **enabler)
{
    (void)flags;
    if (!session || !tt_mem_writable(session, sizeof *session)) return E_POINTER;
    if (enabler && !tt_mem_writable(enabler, sizeof *enabler)) return E_POINTER;
    if (enabler && !tt::com_clear(enabler)) return E_POINTER;
    if (!tt::com_clear(session)) return E_POINTER;
    typedef HRESULT (WINAPI *ms_t)(IMFAttributes_ *, IMFMediaSession_ **);
    const ms_t create_session = (ms_t)tt_mfx_fn("mf", "MFCreateMediaSession");
    if (!create_session) return E_FAIL;
    IMFMediaSession_ *s = nullptr;
    HRESULT hr = create_session(config, &s);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(session, s);
}
/* MFCreatePMPServer (documented) */
static WINAPI HRESULT tt_MFCreatePMPServer(DWORD flags, IMFPMPServer_ **out)
{
    (void)flags;
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    auto *obj = new (std::nothrow) PmpServer;
    if (!obj) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<IMFPMPServer_ *>(obj));
}
/* MFCreatePMPHost@12(flags, &host, &enabler): undocumented; creates an in-process PMP host (no enabler) */
static WINAPI HRESULT tt_MFCreatePMPHost(DWORD flags, IMFPMPHost_ **out, IMFActivate_ **enabler)
{
    (void)flags;
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    if (enabler && !tt_mem_writable(enabler, sizeof *enabler)) return E_POINTER;
    if (enabler && !tt::com_clear(enabler)) return E_POINTER;
    auto *obj = new (std::nothrow) PmpHost;
    if (!obj) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<IMFPMPHost_ *>(obj));
}

/* ================================================================== Win11 / Server 2025 mfplat.dll exports (61) */

/* Named namespace for COM interfaces called on guest objects (avoids GCC IPA devirtualization) */
namespace tt_mfx_iface {

TT_GUID(IID_IMF2DBuffer_mfx,  0x7dc9d5f9, 0x9ed9, 0x44ec, 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb);
TT_GUID(IID_IMF2DBuffer2_mfx, 0x33ae5ea6, 0x4316, 0x436f, 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec);
TT_GUID(IID_IMFVideoSampleAllocatorEx_mfx, 0x545b3a48, 0x3283, 0x4f62, 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f);
TT_GUID(IID_IMFSignedLibrary_mfx, 0x4a724aa9, 0xadda, 0x48b4, 0xa3, 0xc8, 0x91, 0x69, 0x6c, 0xd3, 0xd1, 0x66);
TT_GUID(IID_IMFSystemId_mfx,  0xfff4af3a, 0x1fc1, 0x4ef9, 0xa2, 0x9b, 0xd2, 0x6c, 0x49, 0xe2, 0xf3, 0x1a);
TT_GUID(IID_IWICBitmapSource_mfx, 0x00000120, 0xa8f2, 0x4877, 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94);
TT_GUID(IID_IWICBitmap_mfx,   0x00000121, 0xa8f2, 0x4877, 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94);
TT_GUID(IID_IWICImagingFactory_mfx,  0xec5ec8a9, 0xc395, 0x4314, 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70);
TT_GUID(IID_IWICImagingFactory2_mfx, 0x7b816b45, 0x1996, 0x4476, 0xb1, 0x32, 0xde, 0x9e, 0x24, 0x7c, 0x8a, 0xf0);
TT_GUID(IID_ID3D11Texture2D_mfx,     0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
TT_GUID(IID_IDXGISurface_mfx,        0xcafcb56c, 0x6ac3, 0x4889, 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec);
TT_GUID(IID_IMFDXGIBuffer_mfx,       0xe7174cfa, 0x1c9e, 0x48b1, 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58);
TT_GUID(WICPixelFormat32bppBGRA_mfx,  0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f);
TT_GUID(WICPixelFormat32bppBGR_mfx,   0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0e);
TT_GUID(WICPixelFormat32bppPBGRA_mfx, 0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10);
TT_GUID(WICPixelFormat24bppBGR_mfx,   0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c);
TT_GUID(WICPixelFormat16bppBGR565_mfx,0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0a);
TT_GUID(MF_ACTIVATE_MFT_CLSID_mfx,    0x6821c42b, 0x65a4, 0x4e82, 0x99, 0xbc, 0x9a, 0x88, 0x20, 0x5e, 0xcd, 0x0c);

struct IMF2DBuffer_mfx : tt::IUnknown {
    virtual HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) = 0;
    virtual HRESULT WINAPI Unlock2D() = 0;
    virtual HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) = 0;
    virtual HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) = 0;
    virtual HRESULT WINAPI GetContiguousLength(DWORD *len) = 0;
    virtual HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) = 0;
    virtual HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) = 0;
};

struct IMF2DBuffer2_mfx : IMF2DBuffer_mfx {
    virtual HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) = 0;
    virtual HRESULT WINAPI Copy2DTo(IMF2DBuffer2_mfx *dst) = 0;
};

struct IMFSignedLibrary_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetProcedureAddress(const char *name, void **address) = 0;
};

struct IMFSystemId_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetData(UINT32 *size, BYTE **data) = 0;
    virtual HRESULT WINAPI GetSize(UINT32 *size) = 0;
    virtual HRESULT WINAPI Setup(UINT32 stage, UINT32 cbIn, const BYTE *pbIn, UINT32 *pcbOut, BYTE **ppbOut) = 0;
};

struct IWICBitmapSource_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetPixelFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI GetResolution(double *dpiX, double *dpiY) = 0;
    virtual HRESULT WINAPI CopyPalette(tt::IUnknown *pal) = 0;
    virtual HRESULT WINAPI CopyPixels(const void *rc, UINT stride, UINT cb, BYTE *buf) = 0;
};

struct D3D11_TEXTURE2D_DESC_mfx {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
};

struct ID3D11Texture2D_mfx : tt::IUnknown {
    virtual void WINAPI GetDevice(void **ppDevice) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &guid, UINT *pDataSize, void *pData) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &guid, UINT DataSize, const void *pData) = 0;
    virtual HRESULT WINAPI SetPrivateDataInterface(const GUID &guid, const tt::IUnknown *pData) = 0;
    virtual void WINAPI GetType(UINT *pResourceDimension) = 0;
    virtual void WINAPI SetEvictionPriority(UINT EvictionPriority) = 0;
    virtual UINT WINAPI GetEvictionPriority() = 0;
    virtual void WINAPI GetDesc(D3D11_TEXTURE2D_DESC_mfx *pDesc) = 0;
};

struct IMFDXGIBuffer_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetResource(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI GetSubresourceIndex(UINT *puSubresource) = 0;
    virtual HRESULT WINAPI GetUnknown(const GUID &guid, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SetUnknown(const GUID &guid, tt::IUnknown *pUnkData) = 0;
};

} /* namespace tt_mfx_iface */

namespace {
DWORD g_mf_min_mem_align = 16u;

class CallStackSnapshotObj final : public tt::Com<CallStackSnapshotObj, tt::IUnknown> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
};

class TelemetrySessionObj final : public Attributes<TelemetrySessionObj, IMFAttributes_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes }); }
};

constexpr DWORD mfx_fcc(char a, char b, char c, char d)
{ return (DWORD)(BYTE)a | ((DWORD)(BYTE)b << 8) | ((DWORD)(BYTE)c << 16) | ((DWORD)(BYTE)d << 24); }

static bool mfx_is_planar420(DWORD fourcc)
{
    return fourcc == mfx_fcc('N','V','1','2') || fourcc == mfx_fcc('Y','V','1','2') ||
           fourcc == mfx_fcc('I','Y','U','V') || fourcc == mfx_fcc('I','4','2','0') ||
           fourcc == mfx_fcc('P','0','1','0') || fourcc == mfx_fcc('P','0','1','6') ||
           fourcc == mfx_fcc('N','V','2','1');
}

class TwoDOnOneDBuffer final : public tt::Com<TwoDOnOneDBuffer, IMFMediaBuffer_> {
    struct TwoD final : tt_mfx_iface::IMF2DBuffer2_mfx {
        TwoDOnOneDBuffer *o;
        explicit TwoD(TwoDOnOneDBuffer *owner) : o(owner) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) override
        {
            if (!scanline0 || !pitch || !tt_mem_writable(scanline0, sizeof *scanline0) ||
                !tt_mem_writable(pitch, sizeof *pitch)) return E_POINTER;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
            BYTE *base = nullptr;
            HRESULT hr = o->lock_base(&base);
            if (hr >= 0) {
                BYTE *s0 = o->bottom_up_ ? (base + (size_t)(o->height_ - 1u) * o->row_bytes_) : base;
                LONG pt = o->bottom_up_ ? -(LONG)o->row_bytes_ : (LONG)o->row_bytes_;
                if (!tt_poke(pitch, pt) || !tt_poke(scanline0, s0)) {
                    o->Unlock();
                    return E_POINTER;
                }
            }
            return hr;
        }
        HRESULT WINAPI TT_NOSP Unlock2D() override { return o->Unlock(); }
        HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) override
        {
            if (!scanline0 || !pitch || !tt_mem_writable(scanline0, sizeof *scanline0) ||
                !tt_mem_writable(pitch, sizeof *pitch)) return E_POINTER;
            if (!zero_out(scanline0) || !mfx_poke_u32(pitch, 0u)) return E_POINTER;
            BYTE *lb = nullptr;
            {
                tt::ScopedLock l(o->lock_);
                lb = o->locked_base_;
            }
            if (!lb) return (HRESULT)0x8007000Du; /* ERROR_INVALID_DATA */
            BYTE *s0 = o->bottom_up_ ? (lb + (size_t)(o->height_ - 1u) * o->row_bytes_) : lb;
            LONG pt = o->bottom_up_ ? -(LONG)o->row_bytes_ : (LONG)o->row_bytes_;
            if (!mfx_poke_ptr(scanline0, s0) || !mfx_poke_u32(pitch, (uint32_t)pt)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) override
        {
            return (contiguous && mfx_poke_u32(contiguous, (uint32_t)TRUE)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetContiguousLength(DWORD *len) override
        {
            return (len && tt::com_poke_u32_ms(len, o->total_bytes_)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) override
        {
            if (!dst || len < o->total_bytes_ || !tt_mem_writable(dst, o->total_bytes_))
                return !dst ? E_POINTER : MF_E_BUFFERTOOSMALL;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
            BYTE *base = nullptr;
            HRESULT hr = o->lock_base(&base);
            if (hr >= 0) {
                bool ok = !o->total_bytes_ || (base && tt_copy_guest(dst, base, o->total_bytes_));
                o->Unlock();
                if (!ok) return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) override
        {
            if (!src || len < o->total_bytes_ || !tt_mem_readable(src, o->total_bytes_))
                return !src ? E_POINTER : E_INVALIDARG;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
            BYTE *base = nullptr;
            HRESULT hr = o->lock_base(&base, true);
            if (hr >= 0) {
                bool ok = !o->total_bytes_ || (base && tt_copy_guest(base, src, o->total_bytes_));
                o->Unlock();
                if (!ok) return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) override
        {
            if (!flags || (flags & ~3u)) return E_INVALIDARG;
            if (!scanline0 || !pitch || !start || !len ||
                !tt_mem_writable(scanline0, sizeof *scanline0) || !tt_mem_writable(pitch, sizeof *pitch) ||
                !tt_mem_writable(start, sizeof *start) || !tt_mem_writable(len, sizeof *len))
                return E_POINTER;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
            BYTE *base = nullptr;
            HRESULT hr = o->lock_base(&base, (flags & 2u) != 0);
            if (hr >= 0) {
                BYTE *s0 = o->bottom_up_ ? (base + (size_t)(o->height_ - 1u) * o->row_bytes_) : base;
                LONG pt = o->bottom_up_ ? -(LONG)o->row_bytes_ : (LONG)o->row_bytes_;
                DWORD tb = o->total_bytes_;
                if (!tt_poke(pitch, pt) || !tt_poke(len, tb) || !tt_poke(scanline0, s0)) {
                    o->Unlock();
                    return E_POINTER;
                }
                if (!tt_poke(start, base)) {
                    (void)tt_poke(scanline0, (BYTE *)nullptr);
                    o->Unlock();
                    return E_POINTER;
                }
            }
            return hr;
        }
        HRESULT WINAPI Copy2DTo(tt_mfx_iface::IMF2DBuffer2_mfx *dst) override
        {
            if (!dst || !tt_probe_com_iface(dst, 10, true)) return E_POINTER;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
            BYTE *base = nullptr;
            HRESULT hr = o->lock_base(&base, false);
            if (hr >= 0) {
                refs.hold(o, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->unlock_impl<true>(); });
                BYTE *snap = (BYTE *)tt_heap_alloc(o->total_bytes_ ? o->total_bytes_ : 1, false);
                if (!snap) return E_OUTOFMEMORY;
                tt::UnwindUndo snap_undo(snap, tt_heap_free, false);
                if (o->total_bytes_ && !tt_peek_copy(snap, base, o->total_bytes_)) {
                    refs.undo(o);
                    snap_undo.end();
                    tt_heap_free(snap);
                    return E_POINTER;
                }
                refs.undo(o);   /* Unlock() before calling dst */
                { tt::AppCall app; hr = dst->ContiguousCopyFrom(snap, o->total_bytes_); }
                snap_undo.end();
                tt_heap_free(snap);
            }
            return hr;
        }
    } twod_{ this };

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GuestObjRef<IMFMediaBuffer_> *inner_;
    DWORD offset_, row_bytes_, height_, total_bytes_, cur_len_;
    bool bottom_up_;
    BYTE *locked_base_ = nullptr;
    DWORD lock_count_ = 0;

    HRESULT lock_base(BYTE **out_base, bool for_write = false)
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
        GuestObjRef<IMFMediaBuffer_> *ref = inner_;
        ref->grab();
        refs.hold(ref, [](void *q) { static_cast<GuestObjRef<IMFMediaBuffer_> *>(q)->drop(); });
        BYTE *raw = nullptr;
        DWORD max_l = 0, cur_l = 0;
        HRESULT hr;
        { tt::AppCall app; hr = ref->ptr->Lock(&raw, &max_l, &cur_l); }
        if (hr >= 0) {
            refs.hold(ref->ptr, [](void *q) { tt::AppCall a; static_cast<IMFMediaBuffer_ *>(q)->Unlock(); });
        }
        uintptr_t sub_addr = 0;
        bool ok_addr = hr >= 0 && raw &&
            (uint64_t)max_l >= (uint64_t)offset_ + total_bytes_ &&
            tt::checked_add<uintptr_t>((uintptr_t)raw, offset_, &sub_addr);
        BYTE *sub = ok_addr ? reinterpret_cast<BYTE *>(sub_addr) : nullptr;
        bool ok_mem = ok_addr && (for_write ? tt_mem_writable(sub, total_bytes_) : tt_mem_readable(sub, total_bytes_));
        if (!ok_mem) {
            return hr < 0 ? hr : (ok_addr ? E_ACCESSDENIED_ : MF_E_BUFFERTOOSMALL);
        }
        {
            tt::SysvScopedLock l(lock_);
            locked_base_ = sub;
            lock_count_++;
        }
        refs.give(ref->ptr);
        *out_base = sub;
        return S_OK;
    }

    LONG own_refs_ = 1;
public:
    TwoDOnOneDBuffer(GuestObjRef<IMFMediaBuffer_> *inner, DWORD offset, DWORD row_bytes, DWORD height, DWORD total_bytes, bool bottom_up)
        : inner_(inner), offset_(offset), row_bytes_(row_bytes),
          height_(height), total_bytes_(total_bytes), cur_len_(total_bytes), bottom_up_(bottom_up) {}
    ~TwoDOnOneDBuffer()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TwoDOnOneDBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            in->drop();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == tt_mfx_iface::IID_IMF2DBuffer_mfx || g == tt_mfx_iface::IID_IMF2DBuffer2_mfx) {
            AddRef();
            return tt_com_qi_publish_ref(out, &twod_, &twod_);
        }
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data || !tt_mem_writable(data, sizeof *data)) return E_POINTER;
        if (max && !tt_mem_writable(max, sizeof *max)) return E_POINTER;
        if (cur && !tt_mem_writable(cur, sizeof *cur)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *q) { static_cast<TwoDOnOneDBuffer *>(q)->Release(); });
        BYTE *base = nullptr;
        HRESULT hr = lock_base(&base);
        if (hr >= 0) {
            DWORD cl = 0;
            if (cur) { tt::SysvScopedLock l(lock_); cl = cur_len_; }
            DWORD tb = total_bytes_;
            if ((max && !tt_poke(max, tb)) || (cur && !tt_poke(cur, cl)) || !tt_poke(data, base)) {
                unlock_impl<true>();
                return E_POINTER;
            }
        }
        return hr;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT unlock_impl()
    {
        tt::CallRefs refs;
        GuestObjRef<IMFMediaBuffer_> *ref = nullptr;
        {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
            if (lock_count_ == 0) return S_OK;
            if (--lock_count_ == 0) locked_base_ = nullptr;
            ref = inner_;
            ref->grab();
        }
        refs.hold(ref, [](void *q) { static_cast<GuestObjRef<IMFMediaBuffer_> *>(q)->drop(); });
        HRESULT hr;
        { tt::AppCall app; hr = ref->ptr->Unlock(); }
        return hr;
    }
    HRESULT WINAPI TT_NOSP Unlock() override { return unlock_impl<false>(); }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof *len)) return E_POINTER;
        DWORD cl;
        { tt::ScopedLock l(lock_); cl = cur_len_; }
        return tt::com_poke_u32_ms(len, cl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentLength(DWORD len) override
    {
        if (len > total_bytes_) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        cur_len_ = len;
        return S_OK;
    }
    HRESULT WINAPI GetMaxLength(DWORD *len) override
    {
        return (len && tt::com_poke_u32_ms(len, total_bytes_)) ? S_OK : E_POINTER;
    }
};

class ReusableByteStream final : public tt::Com<ReusableByteStream, IMFByteStream_> {
    LONG own_refs_ = 1;
    GuestObjRef<IMFByteStream_> *inner_;
    template <typename F> HRESULT fwd(F &&fn)
    {
        tt::CallRefs refs;
        GuestObjRef<IMFByteStream_> *r = inner_;
        r->grab();
        refs.hold(r, [](void *q) { static_cast<GuestObjRef<IMFByteStream_> *>(q)->drop(); });
        HRESULT hr;
        { tt::AppCall app; hr = fn(r->ptr); }
        return hr;
    }
public:
    explicit ReusableByteStream(GuestObjRef<IMFByteStream_> *bs) : inner_(bs) {}
    ~ReusableByteStream() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ReusableByteStream *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            in->drop();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFByteStream });
    }
    HRESULT WINAPI TT_NOSP GetCapabilities(DWORD *caps) override { return fwd([&](IMFByteStream_ *s) { return s->GetCapabilities(caps); }); }
    HRESULT WINAPI GetLength(QWORD *len) override { return fwd([&](IMFByteStream_ *s) { return s->GetLength(len); }); }
    HRESULT WINAPI SetLength(QWORD len) override { return fwd([&](IMFByteStream_ *s) { return s->SetLength(len); }); }
    HRESULT WINAPI GetCurrentPosition(QWORD *pos) override { return fwd([&](IMFByteStream_ *s) { return s->GetCurrentPosition(pos); }); }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override { return fwd([&](IMFByteStream_ *s) { return s->SetCurrentPosition(pos); }); }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override { return fwd([&](IMFByteStream_ *s) { return s->IsEndOfStream(eos); }); }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override { return fwd([&](IMFByteStream_ *s) { return s->Read(buf, n, got); }); }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override { return fwd([&](IMFByteStream_ *s) { return s->BeginRead(buf, n, cb, state); }); }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override { return fwd([&](IMFByteStream_ *s) { return s->EndRead(r, got); }); }
    HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *wr) override { return fwd([&](IMFByteStream_ *s) { return s->Write(buf, n, wr); }); }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override { return fwd([&](IMFByteStream_ *s) { return s->BeginWrite(buf, n, cb, state); }); }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *wr) override { return fwd([&](IMFByteStream_ *s) { return s->EndWrite(r, wr); }); }
    HRESULT WINAPI Seek(int origin, LONGLONG offset, DWORD flags, QWORD *pos) override { return fwd([&](IMFByteStream_ *s) { return s->Seek(origin, offset, flags, pos); }); }
    HRESULT WINAPI Flush() override { return fwd([&](IMFByteStream_ *s) { return s->Flush(); }); }
    HRESULT WINAPI TT_NOSP Close() override
    {
        /* Reusable: reset underlying stream position to 0 instead of closing it */
        tt::CallRefs refs;
        GuestObjRef<IMFByteStream_> *r = inner_;
        r->grab();
        refs.hold(r, [](void *q) { static_cast<GuestObjRef<IMFByteStream_> *>(q)->drop(); });
        DWORD caps = 0;
        HRESULT hr;
        { tt::AppCall app; hr = r->ptr->GetCapabilities(&caps); }
        if (hr >= 0 && (caps & 0x4u /* MFBYTESTREAM_IS_SEEKABLE */)) {
            tt::AppCall app;
            r->ptr->SetCurrentPosition(0);
        }
        return S_OK;
    }
};

struct HandleIoOv { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; };
struct HandleIoSc { HandleIoOv ov; LONGLONG ov_pos; DWORD xfer; BYTE chunk[2048]; };
struct HandleIoState {
    HANDLE dup = nullptr;
    tt_object *dup_obj = nullptr;
    HANDLE ev = nullptr;
    tt_object *ev_obj = nullptr;
    HandleIoSc *sc = nullptr;
    bool is_ov = false;
    bool ov_pending = false;
    HandleIoState *next_retired = nullptr;
};
static HandleIoState *g_retired_handle_io_ = nullptr;
static void handle_io_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_handle_io_drain_hook_, handle_io_drain_retired)
static void handle_io_retire(void *p)
{
    auto *st = static_cast<HandleIoState *>(p);
    if (!st) return;
    HandleIoState *h = __atomic_load_n(&g_retired_handle_io_, __ATOMIC_RELAXED);
    do { st->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_handle_io_, &h, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_handle_io_drain_hook_);
}
static void handle_io_repush(void *p)
{
    auto *list = static_cast<HandleIoState *>(p);
    if (!list) return;
    HandleIoState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    HandleIoState *h = __atomic_load_n(&g_retired_handle_io_, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_handle_io_, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_handle_io_drain_hook_);
}
static void handle_io_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_handle_io_, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_handle_io_drain_hook_);
        return;
    }
    tt::UnwindUndo repush(nullptr, handle_io_repush, /*at_end=*/true);
    HandleIoState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_handle_io_, (HandleIoState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        HandleIoState *cur = list;
        if (cur->is_ov && cur->ov_pending && cur->dup && cur->sc) {
            bool still_ours = false;
            { tt::Ref chk = tt::handle(cur->dup, TT_OBJ_FILE); still_ours = chk && chk.get() == cur->dup_obj; }
            if (still_ours) {
                auto cio = (BOOL (WINAPI *)(HANDLE, void *))tt_mfx_fn("kernel32", "CancelIoEx");
                auto gor = (BOOL (WINAPI *)(HANDLE, HandleIoOv *, DWORD *, BOOL))tt_mfx_fn("kernel32", "GetOverlappedResult");
                BOOL cancelled = cio ? cio(cur->dup, &cur->sc->ov) : FALSE;
                if (gor && (cancelled || __atomic_load_n(&cur->sc->ov.Internal, __ATOMIC_ACQUIRE) == 0x103u /* STATUS_PENDING */))
                    gor(cur->dup, &cur->sc->ov, &cur->sc->xfer, TRUE);
            }
            cur->ov_pending = false;
        }
        if (HandleIoSc *sc = cur->sc) {
            cur->sc = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_heap_free(sc);
        }
        if (HANDLE ev = cur->ev) {
            tt_object *ev_obj = cur->ev_obj;
            cur->ev = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_handle_close_if(ev, ev_obj);
        }
        if (tt_object *ev_obj = cur->ev_obj) {
            cur->ev_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(ev_obj);
        }
        if (HANDLE dup = cur->dup) {
            tt_object *dup_obj = cur->dup_obj;
            cur->dup = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_handle_close_if(dup, dup_obj);
        }
        if (tt_object *dup_obj = cur->dup_obj) {
            cur->dup_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(dup_obj);
        }
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

class HandleByteStream final : public tt::Com<HandleByteStream, IMFByteStream_> {
    struct IoResultObj final : tt::LiveCom<IoResultObj, tt::IUnknown> {
        ULONG transferred = 0;
        explicit IoResultObj(ULONG n) : transferred(n) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE h_ = nullptr;
    DWORD caps_ = 0;
    bool closed_ = false;
public:
    HandleByteStream(HANDLE h, DWORD caps) : h_(h), caps_(caps) {}
    ~HandleByteStream()
    {
        if (h_) {
            auto ch = (BOOL (WINAPI *)(HANDLE))tt_mfx_fn("kernel32", "CloseHandle");
            if (ch) ch(h_);
        }
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFByteStream });
    }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override
    {
        return (caps && tt::com_poke_u32_ms(caps, caps_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetLength(QWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof *len)) return E_POINTER;
        LONGLONG sz = 0;
        {
            tt::ScopedLock l(lock_);
            if (closed_ || !h_) return E_HANDLE_;
            auto gfs = (BOOL (WINAPI *)(HANDLE, LONGLONG *))tt_mfx_fn("kernel32", "GetFileSizeEx");
            if (!gfs || !gfs(h_, &sz)) return E_FAIL;
        }
        return mfx_poke_u64(len, (QWORD)sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetLength(QWORD len) override
    {
        if (!(caps_ & 0x2u)) return E_ACCESSDENIED_;
        tt::ScopedLock l(lock_);
        if (closed_ || !h_) return E_HANDLE_;
        auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
        auto seof = (BOOL (WINAPI *)(HANDLE))tt_mfx_fn("kernel32", "SetEndOfFile");
        if (!sfpe || !seof) return E_FAIL;
        LONGLONG cur = 0;
        sfpe(h_, 0, &cur, 1 /* FILE_CURRENT */);
        if (!sfpe(h_, (LONGLONG)len, nullptr, 0 /* FILE_BEGIN */) || !seof(h_)) return E_FAIL;
        sfpe(h_, cur, nullptr, 0);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(QWORD *pos) override
    {
        if (!pos || !tt_mem_writable(pos, sizeof *pos)) return E_POINTER;
        LONGLONG cur = 0;
        {
            tt::ScopedLock l(lock_);
            if (closed_ || !h_) return E_HANDLE_;
            auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
            if (!sfpe || !sfpe(h_, 0, &cur, 1)) return E_FAIL;
        }
        return mfx_poke_u64(pos, (QWORD)cur) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override
    {
        tt::ScopedLock l(lock_);
        if (closed_ || !h_) return E_HANDLE_;
        auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
        return (sfpe && sfpe(h_, (LONGLONG)pos, nullptr, 0)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI TT_NOSP IsEndOfStream(BOOL *eos) override
    {
        if (!eos || !tt_mem_writable(eos, sizeof *eos)) return E_POINTER;
        QWORD pos = 0, len = 0;
        HRESULT hr = GetCurrentPosition(&pos);
        if (hr < 0) return hr;
        hr = GetLength(&len);
        if (hr < 0) return hr;
        return mfx_poke_u32(eos, (pos >= len) ? (uint32_t)TRUE : (uint32_t)FALSE) ? S_OK : E_POINTER;
    }
    HANDLE dup_handle()
    {
        tt::SysvScopedLock l(lock_);
        if (closed_ || !h_) return nullptr;
        auto gcp = (HANDLE (WINAPI *)())tt_mfx_fn("kernel32", "GetCurrentProcess");
        auto dh = (BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD))tt_mfx_fn("kernel32", "DuplicateHandle");
        if (!gcp || !dh) return nullptr;
        HANDLE cur = gcp(), dup = nullptr;
        if (!dh(cur, h_, cur, &dup, 0, FALSE, 2u /* DUPLICATE_SAME_ACCESS */)) return nullptr;
        return dup;
    }
    [[gnu::noinline]] HRESULT WINAPI read_nonzero(BYTE *buf, ULONG n, ULONG *got)
    {
        handle_io_drain_retired();
        auto rf = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_mfx_fn("kernel32", "ReadFile");
        auto gor = (BOOL (WINAPI *)(HANDLE, HandleIoOv *, DWORD *, BOOL))tt_mfx_fn("kernel32", "GetOverlappedResult");
        auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
        if (!rf) return E_FAIL;
        tt::UnwindUndo io_undo(nullptr, handle_io_retire, /*at_end=*/true);
        auto *st = new (std::nothrow) HandleIoState();
        if (!st) return E_OUTOFMEMORY;
        { tt::NoStop ns; io_undo.held(st); }
        auto retire_st = [&]() {
            { tt::NoStop ns; io_undo.end(); handle_io_retire(st); }
            handle_io_drain_retired();
        };
        HANDLE dup = dup_handle();
        if (!dup) { retire_st(); return E_HANDLE_; }
        tt_object *dup_obj = tt_handle_get(dup, 0);
        { tt::NoStop ns; st->dup = dup; st->dup_obj = dup_obj; }
        bool is_ov = false;
        { tt::Ref fref = tt::handle(dup, TT_OBJ_FILE); is_ov = fref && fref->u.file.overlapped; }
        st->is_ov = is_ov;
        auto *sc = (HandleIoSc *)tt_heap_alloc(sizeof(HandleIoSc), true);
        if (!sc) { retire_st(); return E_OUTOFMEMORY; }
        { tt::NoStop ns; st->sc = sc; }
        HANDLE ev = nullptr;
        bool seekable = false;
        if (is_ov) {
            auto ce = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))tt_mfx_fn("kernel32", "CreateEventW");
            if (!ce || !gor || !(ev = ce(nullptr, TRUE, FALSE, nullptr))) { retire_st(); return E_FAIL; }
            tt_object *ev_obj = tt_handle_get(ev, 0);
            { tt::NoStop ns; st->ev = ev; st->ev_obj = ev_obj; }
            if (sfpe && sfpe(dup, 0, &sc->ov_pos, 1 /* FILE_CURRENT */)) seekable = true;
        }
        LONGLONG ov_pos = sc->ov_pos;
        ULONG total = 0;
        HRESULT hr = S_OK;
        while (total < n) {
            if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) { hr = total ? S_OK : E_HANDLE_; break; }
            DWORD step = (n - total) > sizeof(sc->chunk) ? (DWORD)sizeof(sc->chunk) : (DWORD)(n - total);
            sc->xfer = 0;
            BOOL ok;
            if (is_ov) {
                sc->ov = {};
                sc->ov.Offset = (DWORD)ov_pos;
                sc->ov.OffsetHigh = (DWORD)((uint64_t)ov_pos >> 32);
                /* bit 0 suppresses IOCP posting so internal sync I/O never posts a dead OVERLAPPED* */
                sc->ov.hEvent = (HANDLE)((uintptr_t)ev | 1u);
                st->ov_pending = true;
                ok = rf(dup, sc->chunk, step, &sc->xfer, &sc->ov);
                if (!ok && tt_get_last_error() == 997 /* ERROR_IO_PENDING */)
                    ok = gor(dup, &sc->ov, &sc->xfer, TRUE);
                st->ov_pending = false;
                if (!ok && tt_get_last_error() == 38 /* ERROR_HANDLE_EOF */) { sc->xfer = 0; break; }
                if (ok) ov_pos += sc->xfer;
            } else {
                ok = rf(dup, sc->chunk, step, &sc->xfer, nullptr);
            }
            if (!ok) { hr = total ? S_OK : E_FAIL; break; }
            DWORD rd = sc->xfer;
            if (rd == 0) break;
            if (!tt_poke_copy(buf + total, sc->chunk, rd)) { hr = E_POINTER; break; }
            total += rd;
            if (rd < step) break;
        }
        if (is_ov && seekable && sfpe) sfpe(dup, ov_pos, nullptr, 0 /* FILE_BEGIN */);
        retire_st();
        if (!tt_poke(got, total)) return E_POINTER;
        return hr;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT read_dispatch(BYTE *buf, ULONG n, ULONG *got)
    {
        if (!got || !tt_mem_writable(got, sizeof *got) || !tt_poke(got, (ULONG)0)) return E_POINTER;
        if (n && (!buf || !tt_mem_writable(buf, n))) return E_POINTER;
        if (!(caps_ & 0x1u)) return E_ACCESSDENIED_;
        if (n == 0) {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
            return (closed_ || !h_) ? E_HANDLE_ : S_OK;
        }
        return read_nonzero(buf, n, got);
    }
    [[gnu::noinline]] HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override { return read_dispatch<false>(buf, n, got); }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_POINTER;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG got = 0;
        HRESULT hr = read_dispatch<true>(buf, n, &got);
        IoResultObj *io = new (std::nothrow) IoResultObj(got);
        if (!io) return E_OUTOFMEMORY;
        if (!io->publish()) { io->Release(); return E_OUTOFMEMORY; }
        IMFAsyncResult_ *ar = nullptr;
        HRESULT ahr = tt_mf_create_async_result(io, cb, state, &ar);
        io->Release();
        if (ahr < 0 || !ar) return ahr < 0 ? ahr : E_OUTOFMEMORY;
        ar->SetStatus(hr);
        ahr = tt_mf_invoke(ar);
        ar->Release();
        return ahr;
    }
    HRESULT WINAPI TT_NOSP EndRead(IMFAsyncResult_ *r, ULONG *got) override
    {
        if (!r || !tt_probe_com_iface(r, 8, true)) return E_INVALIDARG;
        if (!got || !tt_mem_writable(got, sizeof *got) || !tt_poke(got, (ULONG)0)) return E_POINTER;
        HRESULT st, ohr;
        tt::IUnknown *obj = nullptr;
        { tt::AppCall app; st = r->GetStatus(); ohr = r->GetObject(&obj); }
        ULONG xfer = 0;
        bool have_xfer = false;
        if (ohr >= 0 && obj) {
            if (auto io = IoResultObj::acquire(obj)) { xfer = io->transferred; have_xfer = true; }
            if (tt_probe_com_iface(obj, 3, true)) { tt::AppCall app; obj->Release(); }
        }
        if (have_xfer && !tt_poke(got, xfer)) return E_POINTER;
        return st;
    }
    [[gnu::noinline]] HRESULT WINAPI write_nonzero(const BYTE *buf, ULONG n, ULONG *wr)
    {
        handle_io_drain_retired();
        auto wf = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))tt_mfx_fn("kernel32", "WriteFile");
        auto gor = (BOOL (WINAPI *)(HANDLE, HandleIoOv *, DWORD *, BOOL))tt_mfx_fn("kernel32", "GetOverlappedResult");
        auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
        if (!wf) return E_FAIL;
        tt::UnwindUndo io_undo(nullptr, handle_io_retire, /*at_end=*/true);
        auto *st = new (std::nothrow) HandleIoState();
        if (!st) return E_OUTOFMEMORY;
        { tt::NoStop ns; io_undo.held(st); }
        auto retire_st = [&]() {
            { tt::NoStop ns; io_undo.end(); handle_io_retire(st); }
            handle_io_drain_retired();
        };
        HANDLE dup = dup_handle();
        if (!dup) { retire_st(); return E_HANDLE_; }
        tt_object *dup_obj = tt_handle_get(dup, 0);
        { tt::NoStop ns; st->dup = dup; st->dup_obj = dup_obj; }
        bool is_ov = false;
        { tt::Ref fref = tt::handle(dup, TT_OBJ_FILE); is_ov = fref && fref->u.file.overlapped; }
        st->is_ov = is_ov;
        auto *sc = (HandleIoSc *)tt_heap_alloc(sizeof(HandleIoSc), true);
        if (!sc) { retire_st(); return E_OUTOFMEMORY; }
        { tt::NoStop ns; st->sc = sc; }
        HANDLE ev = nullptr;
        bool seekable = false;
        if (is_ov) {
            auto ce = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))tt_mfx_fn("kernel32", "CreateEventW");
            if (!ce || !gor || !(ev = ce(nullptr, TRUE, FALSE, nullptr))) { retire_st(); return E_FAIL; }
            tt_object *ev_obj = tt_handle_get(ev, 0);
            { tt::NoStop ns; st->ev = ev; st->ev_obj = ev_obj; }
            if (sfpe && sfpe(dup, 0, &sc->ov_pos, 1 /* FILE_CURRENT */)) seekable = true;
        }
        LONGLONG ov_pos = sc->ov_pos;
        ULONG total = 0;
        HRESULT hr = S_OK;
        while (total < n) {
            if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) { hr = total ? S_OK : E_HANDLE_; break; }
            DWORD step = (n - total) > sizeof(sc->chunk) ? (DWORD)sizeof(sc->chunk) : (DWORD)(n - total);
            if (!tt_peek_copy(sc->chunk, buf + total, step)) { hr = E_POINTER; break; }
            sc->xfer = 0;
            BOOL ok;
            if (is_ov) {
                sc->ov = {};
                sc->ov.Offset = (DWORD)ov_pos;
                sc->ov.OffsetHigh = (DWORD)((uint64_t)ov_pos >> 32);
                /* bit 0 suppresses IOCP posting so internal sync I/O never posts a dead OVERLAPPED* */
                sc->ov.hEvent = (HANDLE)((uintptr_t)ev | 1u);
                st->ov_pending = true;
                ok = wf(dup, sc->chunk, step, &sc->xfer, &sc->ov);
                if (!ok && tt_get_last_error() == 997 /* ERROR_IO_PENDING */)
                    ok = gor(dup, &sc->ov, &sc->xfer, TRUE);
                st->ov_pending = false;
                if (ok) ov_pos += sc->xfer;
            } else {
                ok = wf(dup, sc->chunk, step, &sc->xfer, nullptr);
            }
            if (!ok) { hr = total ? S_OK : E_FAIL; break; }
            DWORD wrote = sc->xfer;
            total += wrote;
            if (wrote < step) break;
        }
        if (is_ov && seekable && sfpe) sfpe(dup, ov_pos, nullptr, 0 /* FILE_BEGIN */);
        retire_st();
        if (!tt_poke(wr, total)) return E_POINTER;
        return hr;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT write_dispatch(const BYTE *buf, ULONG n, ULONG *wr)
    {
        if (!wr || !tt_mem_writable(wr, sizeof *wr) || !tt_poke(wr, (ULONG)0)) return E_POINTER;
        if (n && (!buf || !tt_mem_readable(buf, n))) return E_POINTER;
        if (!(caps_ & 0x2u)) return E_ACCESSDENIED_;
        if (n == 0) {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
            return (closed_ || !h_) ? E_HANDLE_ : S_OK;
        }
        return write_nonzero(buf, n, wr);
    }
    [[gnu::noinline]] HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *wr) override { return write_dispatch<false>(buf, n, wr); }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_POINTER;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG wr = 0;
        HRESULT hr = write_dispatch<true>(buf, n, &wr);
        IoResultObj *io = new (std::nothrow) IoResultObj(wr);
        if (!io) return E_OUTOFMEMORY;
        if (!io->publish()) { io->Release(); return E_OUTOFMEMORY; }
        IMFAsyncResult_ *ar = nullptr;
        HRESULT ahr = tt_mf_create_async_result(io, cb, state, &ar);
        io->Release();
        if (ahr < 0 || !ar) return ahr < 0 ? ahr : E_OUTOFMEMORY;
        ar->SetStatus(hr);
        ahr = tt_mf_invoke(ar);
        ar->Release();
        return ahr;
    }
    HRESULT WINAPI TT_NOSP EndWrite(IMFAsyncResult_ *r, ULONG *wr) override { return EndRead(r, wr); }
    HRESULT WINAPI TT_NOSP Seek(int origin, LONGLONG offset, DWORD, QWORD *pos) override
    {
        if (pos && !tt_mem_writable(pos, sizeof *pos)) return E_POINTER;
        DWORD method = (origin == 0 /* msoBegin */) ? 0u : (origin == 1 /* msoCurrent */ ? 1u : 2u);
        if (origin < 0 || origin > 2) return E_INVALIDARG;
        LONGLONG np = 0;
        {
            tt::ScopedLock l(lock_);
            if (closed_ || !h_) return E_HANDLE_;
            auto sfpe = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_mfx_fn("kernel32", "SetFilePointerEx");
            if (!sfpe || !sfpe(h_, offset, &np, method)) return E_FAIL;
        }
        if (pos && !mfx_poke_u64(pos, (QWORD)np)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        tt::ScopedLock l(lock_);
        if (closed_ || !h_) return E_HANDLE_;
        auto fb = (BOOL (WINAPI *)(HANDLE))tt_mfx_fn("kernel32", "FlushFileBuffers");
        if (fb) fb(h_);
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        HANDLE drop = nullptr;
        {
            tt::ScopedLock l(lock_);
            __atomic_store_n(&closed_, true, __ATOMIC_RELEASE);
            drop = h_;
            h_ = nullptr;
        }
        if (drop) {
            auto cio = (BOOL (WINAPI *)(HANDLE, void *))tt_mfx_fn("kernel32", "CancelIoEx");
            if (cio) cio(drop, nullptr);
            auto ch = (BOOL (WINAPI *)(HANDLE))tt_mfx_fn("kernel32", "CloseHandle");
            if (ch) ch(drop);
        }
        return S_OK;
    }
};

class InprocClsidActivate final : public ActivateBase<InprocClsidActivate> {
public:
    HRESULT create(tt::IUnknown **out)
    {
        GUID clsid = {};
        if (GetGUID(tt_mfx_iface::MF_ACTIVATE_MFT_CLSID_mfx, &clsid) < 0)
            return MF_E_ATTRIBUTENOTFOUND;
        auto cci = (HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **))tt_mfx_fn("ole32", "CoCreateInstance");
        if (!cci) return E_FAIL;
        return cci(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IUnknown, (void **)out);
    }
};

class MediaExtensionActivate final : public ActivateBase<MediaExtensionActivate> {
    std::u16string id_;
    GuestObjRef<tt::IUnknown> *cfg_ = nullptr;
public:
    MediaExtensionActivate(std::u16string id, tt::IUnknown *cfg) : id_(std::move(id))
    {
        if (cfg) {
            { tt::AppCall app; cfg->AddRef(); }
            cfg_ = new (std::nothrow) GuestObjRef<tt::IUnknown>(cfg);
            if (!cfg_) { tt::AppCall app; cfg->Release(); }
        }
    }
    void drain_derived_fields()
    {
        if (auto *c = cfg_) { cfg_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); c->drop(); }
    }
    ~MediaExtensionActivate() { cfg_ = nullptr; }
    HRESULT create(tt::IUnknown **out)
    {
        auto wcs = (HRESULT (WINAPI *)(const WCHAR *, UINT32, void **))tt_mfx_fn("combase", "WindowsCreateString");
        auto wds = (HRESULT (WINAPI *)(void *))tt_mfx_fn("combase", "WindowsDeleteString");
        auto ro = (HRESULT (WINAPI *)(void *, void **))tt_mfx_fn("combase", "RoActivateInstance");
        if (wcs && wds && ro) {
            void *hs = nullptr;
            if (wcs((const WCHAR *)id_.c_str(), (UINT32)id_.size(), &hs) >= 0 && hs) {
                void *inst = nullptr;
                HRESULT hr = ro(hs, &inst);
                wds(hs);
                if (hr >= 0 && inst) { *out = (tt::IUnknown *)inst; return S_OK; }
            }
        }
        auto cfs = (HRESULT (WINAPI *)(const WCHAR *, GUID *))tt_mfx_fn("ole32", "CLSIDFromString");
        auto cci = (HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **))tt_mfx_fn("ole32", "CoCreateInstance");
        GUID clsid = {};
        if (cfs && cci && cfs((const WCHAR *)id_.c_str(), &clsid) >= 0)
            return cci(&clsid, nullptr, 1, &IID_IUnknown, (void **)out);
        return (HRESULT)0x80040154u; /* REGDB_E_CLASSNOTREG */
    }
};

class ByteStreamActivate final : public ActivateBase<ByteStreamActivate> {
    GuestObjRef<IMFByteStream_> *bs_;
public:
    explicit ByteStreamActivate(GuestObjRef<IMFByteStream_> *bs) : bs_(bs) {}
    void drain_derived_fields()
    {
        if (auto *b = bs_) { bs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->drop(); }
    }
    ~ByteStreamActivate() { bs_ = nullptr; }
    HRESULT create(tt::IUnknown **out)
    {
        GuestObjRef<IMFByteStream_> *r = bs_;
        r->grab();
        { tt::AppCall app; r->ptr->AddRef(); }
        *out = r->ptr;
        r->drop();
        return S_OK;
    }
};

class UrlSourceActivate final : public ActivateBase<UrlSourceActivate> {
    std::u16string url_;
public:
    explicit UrlSourceActivate(std::u16string url) : url_(std::move(url)) {}
    HRESULT create(tt::IUnknown **out)
    {
        auto csr = (HRESULT (WINAPI *)(IMFSourceResolver_ **))tt_mfx_fn("mfplat", "MFCreateSourceResolver");
        if (!csr) return E_FAIL;
        IMFSourceResolver_ *sr = nullptr;
        HRESULT hr = csr(&sr);
        if (hr < 0 || !sr) return hr < 0 ? hr : E_FAIL;
        DWORD obj_type = 2; /* MF_OBJECT_INVALID */
        tt::IUnknown *src = nullptr;
        hr = sr->CreateObjectFromURL((const WCHAR *)url_.c_str(), 1u /* MF_RESOLUTION_MEDIASOURCE */, nullptr, &obj_type, &src);
        sr->Release();
        if (hr < 0 || !src) return hr < 0 ? hr : E_FAIL;
        *out = src;
        return S_OK;
    }
};

class SoundEventSchemeHandler final : public tt::Com<SoundEventSchemeHandler, IMFSchemeHandler_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFSchemeHandler });
    }
    HRESULT WINAPI BeginCreateObject(const WCHAR *url, DWORD flags, tt::IUnknown *, tt::IUnknown **cancel_cookie,
                                     IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (cancel_cookie && !tt_mem_writable(cancel_cookie, sizeof *cancel_cookie)) return E_POINTER;
        if (!url || !cb || !tt_probe_com_iface(cb, 5, true)) return E_POINTER;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        if (cancel_cookie && !tt::com_clear(cancel_cookie)) return E_POINTER;
        (void)flags;
        std::u16string u;
        if (!tt_read_guest_wstr(url, u) || u.empty()) return E_INVALIDARG;
        IMFAsyncResult_ *ar = nullptr;
        HRESULT hr = tt_mf_create_async_result(nullptr, cb, state, &ar);
        if (hr < 0 || !ar) return hr < 0 ? hr : E_OUTOFMEMORY;
        ar->SetStatus(E_FILE_NOT_FOUND_);
        hr = tt_mf_invoke(ar);
        ar->Release();
        return hr;
    }
    HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *r, DWORD *type, tt::IUnknown **obj) override
    {
        if (!r || !tt_probe_com_iface(r, 8, true)) return E_INVALIDARG;
        if (!type || !tt_mem_writable(type, sizeof *type)) return E_POINTER;
        if (!obj || !tt_mem_writable(obj, sizeof *obj)) return E_POINTER;
        if (!tt::com_poke_u32_ms(type, 2u /* MF_OBJECT_INVALID */) || !tt::com_clear(obj)) return E_POINTER;
        HRESULT st;
        { tt::AppCall app; st = r->GetStatus(); }
        return st < 0 ? st : E_FAIL;
    }
    HRESULT WINAPI CancelObjectCreation(tt::IUnknown *) override { return MF_E_NOT_FOUND; }
};

class SignedLibraryObj final : public tt::Com<SignedLibraryObj, tt_mfx_iface::IMFSignedLibrary_mfx> {
    LONG sl_refs_ = 1;
    HMODULE mod_;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) release_cold(uintptr_t p, uintptr_t)
    {
        auto *self = reinterpret_cast<SignedLibraryObj *>(p);
        HMODULE m = std::exchange(self->mod_, nullptr);
        delete self;
        if (m) {
            auto fl = (BOOL (WINAPI *)(HMODULE))tt_mfx_fn("kernel32", "FreeLibrary");
            if (fl) fl(m);
        }
        return 0;
    }
public:
    explicit SignedLibraryObj(HMODULE m) : mod_(m) {}
    ~SignedLibraryObj() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&sl_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&sl_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &tt_mfx_iface::IID_IMFSignedLibrary_mfx });
    }
    HRESULT WINAPI GetProcedureAddress(const char *name, void **address) override
    {
        if (!tt::com_clear(address)) return E_POINTER;
        if (!name) return E_POINTER;
        std::string nm;
        if (!tt_read_guest_astr(name, nm) || nm.empty()) return E_INVALIDARG;
        auto gpa = (void *(WINAPI *)(HMODULE, const char *))tt_mfx_fn("kernel32", "GetProcAddress");
        if (!gpa) return E_FAIL;
        void *p = gpa(mod_, nm.c_str());
        if (!p) return (HRESULT)0x8007007Fu; /* ERROR_PROC_NOT_FOUND */
        return tt::com_poke_ptr_ms(address, p) ? S_OK : E_POINTER;
    }
};

class SystemIdObj final : public tt::Com<SystemIdObj, tt_mfx_iface::IMFSystemId_mfx> {
    BYTE id_[16];
public:
    SystemIdObj()
    {
        uint64_t a = tt_fnv1a_64("Titania-MF-SystemId-A", 21);
        uint64_t b = tt_fnv1a_64("Titania-MF-SystemId-B", 21);
        memcpy(id_, &a, 8);
        memcpy(id_ + 8, &b, 8);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &tt_mfx_iface::IID_IMFSystemId_mfx });
    }
    HRESULT WINAPI GetData(UINT32 *size, BYTE **data) override
    {
        if (!size || !data || !tt_mem_writable(size, sizeof *size) || !tt_mem_writable(data, sizeof *data))
            return E_POINTER;
        if (!mfx_poke_u32(size, 0u) || !zero_out(data)) return E_POINTER;
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(sizeof id_);
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, id_, sizeof id_);
        if (!mfx_poke_u32(size, (UINT32)sizeof id_) || !mfx_poke_ptr(data, buf)) {
            (void)mfx_poke_u32(size, 0u);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetSize(UINT32 *size) override
    {
        return (size && tt::com_poke_u32_ms(size, (UINT32)sizeof id_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Setup(UINT32 stage, UINT32 cbIn, const BYTE *pbIn, UINT32 *pcbOut, BYTE **ppbOut) override
    {
        if (cbIn && (!pbIn || !tt_mem_readable(pbIn, cbIn))) return E_INVALIDARG;
        if (pcbOut && !tt_mem_writable(pcbOut, sizeof *pcbOut)) return E_POINTER;
        if (ppbOut && !tt_mem_writable(ppbOut, sizeof *ppbOut)) return E_POINTER;
        if (pcbOut && !tt::com_poke_u32_ms(pcbOut, 0u)) return E_POINTER;
        if (ppbOut && !mfx_poke_ptr(ppbOut, (BYTE *)nullptr)) return E_POINTER;
        if (pcbOut && ppbOut) {
            BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(sizeof id_);
            if (!buf) return E_OUTOFMEMORY;
            uint64_t h1 = tt_fnv1a_64_update(tt_fnv1a_64(id_, sizeof id_), &stage, sizeof stage);
            for (UINT32 off = 0; off < cbIn; ) {
                BYTE tmp[512];
                UINT32 step = cbIn - off;
                if (step > sizeof tmp) step = (UINT32)sizeof tmp;
                if (!tt_peek_copy(tmp, pbIn + off, step)) { tt_CoTaskMemFree(buf); return E_INVALIDARG; }
                h1 = tt_fnv1a_64_update(h1, tmp, step);
                off += step;
            }
            uint64_t h2 = tt_fnv1a_64_update(h1, id_, sizeof id_);
            memcpy(buf, &h1, 8);
            memcpy(buf + 8, &h2, 8);
            if (!tt::com_poke_u32_ms(pcbOut, (UINT32)sizeof id_)) { tt_CoTaskMemFree(buf); return E_POINTER; }
            if (!mfx_poke_ptr(ppbOut, buf)) {
                (void)tt::com_poke_u32_ms(pcbOut, 0u);
                tt_CoTaskMemFree(buf);
                return E_POINTER;
            }
        }
        return S_OK;
    }
};

} // namespace

static WINAPI HRESULT tt_MFCallStackTracingClearSnapshot(void *snap) { (void)snap; return S_OK; }
static WINAPI HRESULT tt_MFCallStackTracingRestoreSnapshot(void *snap) { (void)snap; return S_OK; }
static WINAPI HRESULT tt_MFCallStackTracingTakeSnapshot(void **snap)
{
    if (!snap || !tt_mem_writable(snap, sizeof *snap)) return E_POINTER;
    auto *obj = new (std::nothrow) CallStackSnapshotObj;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(snap, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCallStackTracingLogSessionErrors(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return S_OK; }
static WINAPI void *tt_MFGetCallStackTracingWeakReference(void) { return nullptr; }
static WINAPI BOOL tt_MFCanEnableHWDRMByDefault(void) { return FALSE; }
static WINAPI HRESULT tt_MFCheckEnabledViaAppService(void *a1, void *a2, BOOL *enabled)
{ (void)a1; (void)a2; return (enabled && mfx_poke_u32(enabled, (uint32_t)FALSE)) ? S_OK : E_POINTER; }
static WINAPI HRESULT tt_MFInvalidateMFTEnumCache(void) { return S_OK; }
static WINAPI DWORD tt_MFGetPlatformFlags(void) { return 0; }
static WINAPI HRESULT tt_MFSetMinimumMemoryAlignment(DWORD align)
{
    if (align && (align & (align - 1u))) return E_INVALIDARG;
    __atomic_store_n(&g_mf_min_mem_align, align ? align : 16u, __ATOMIC_RELAXED);
    return S_OK;
}
static WINAPI HRESULT tt_MFSetWindowForContentProtection(HWND hwnd) { (void)hwnd; return S_OK; }
static WINAPI HRESULT tt_MFGetDXGIDeviceManageMode(void *mgr, DWORD *mode)
{ (void)mgr; return (mode && tt::com_poke_u32_ms(mode, 0u)) ? S_OK : E_POINTER; }

static WINAPI HRESULT tt_MFIsBottomUpFormat(DWORD fourcc, BOOL *is_bottom_up)
{
    /* Uncompressed RGB D3DFORMATs (20..23: R8G8B8, A8R8G8B8, X8R8G8B8, R5G6B5) are bottom-up by default */
    uint32_t v = (fourcc == 20u || fourcc == 21u || fourcc == 22u || fourcc == 23u) ? (uint32_t)TRUE : (uint32_t)FALSE;
    return (is_bottom_up && mfx_poke_u32(is_bottom_up, v)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_MFIsContentProtectionDeviceSupported(const GUID *sys_id, BOOL *supported)
{
    if (!supported || !mfx_poke_u32(supported, (uint32_t)FALSE)) return E_POINTER;
    if (!sys_id || !tt_mem_readable(sys_id, sizeof *sys_id)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_MFGetContentProtectionSystemCLSID(const GUID *sys_id, GUID *clsid)
{
    if (!clsid || !tt_poke_zero(clsid, sizeof *clsid)) return E_POINTER;
    if (!sys_id || !tt_mem_readable(sys_id, sizeof *sys_id)) return E_POINTER;
    return (HRESULT)0x80040154u; /* REGDB_E_CLASSNOTREG */
}

static WINAPI TT_NOSP HRESULT tt_MFGetSupportedMimeTypes(PROPVARIANT *pv)
{
    PROPVARIANT snap{};
    if (!pv || !tt_mem_writable(pv, sizeof *pv) || !tt_peek_copy(&snap, pv, sizeof snap)) return E_POINTER;
    if (snap.vt != 0 /* VT_EMPTY */) return (HRESULT)0xC00D36EAu /* MF_E_PROPERTY_NOT_EMPTY */;
    return tt_poke_zero(pv, sizeof *pv) ? S_OK : E_POINTER;
}
static WINAPI TT_NOSP HRESULT tt_MFGetSupportedSchemes(PROPVARIANT *pv)
{
    PROPVARIANT snap{};
    if (!pv || !tt_mem_writable(pv, sizeof *pv) || !tt_peek_copy(&snap, pv, sizeof snap)) return E_POINTER;
    if (snap.vt != 0 /* VT_EMPTY */) return (HRESULT)0xC00D36EAu /* MF_E_PROPERTY_NOT_EMPTY */;
    return tt_poke_zero(pv, sizeof *pv) ? S_OK : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFEnumLocalMFTRegistrations(void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateCollection");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MFCreateMemoryBufferFromRawBuffer(void *raw_buf, DWORD max_len, DWORD cur_len,
                                                           DWORD flags, void *cb, void **out)
{
    (void)flags; (void)cb;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!raw_buf || (cur_len > max_len)) return E_INVALIDARG;
    if (cur_len && !tt_mem_readable(raw_buf, cur_len)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(DWORD, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateMemoryBuffer");
    if (!fn) return E_NOTIMPL;
    void *mb = nullptr;
    HRESULT hr = fn(max_len, &mb);
    if (hr < 0 || !mb) return hr;
    if (cur_len) {
        auto *buf = static_cast<IMFMediaBuffer_ *>(mb);
        BYTE *dst = nullptr;
        DWORD dmax = 0, dcur = 0;
        hr = buf->Lock(&dst, &dmax, &dcur);
        if (hr < 0 || !dst || dmax < cur_len) {
            if (hr >= 0) buf->Unlock();
            buf->Release();
            return hr < 0 ? hr : E_FAIL;
        }
        bool ok = tt_peek_copy(dst, raw_buf, cur_len);
        buf->Unlock();
        if (!ok) {
            buf->Release();
            return E_POINTER;
        }
        hr = buf->SetCurrentLength(cur_len);
        if (hr < 0) {
            buf->Release();
            return hr;
        }
    }
    if (!tt::com_poke_ptr_ms(out, mb)) { static_cast<IMFMediaBuffer_ *>(mb)->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateAlignedSharedMemoryBuffer(HANDLE hsec, DWORD max_len, DWORD align, DWORD flags, void **out)
{
    (void)hsec; (void)flags;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(DWORD, DWORD, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateAlignedMemoryBuffer");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(max_len, align ? align : 15u, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MFCreate2DMediaBufferOn1DMediaBuffer(void *buf1d, DWORD offset, DWORD width, DWORD height,
                                                              DWORD fourcc, BOOL bottom_up, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!buf1d) return E_POINTER;
    auto *mb = static_cast<IMFMediaBuffer_ *>(buf1d);
    if (!tt_probe_com_iface(mb, 8, true)) return E_INVALIDARG;
    if (width == 0 || height == 0) return E_INVALIDARG;
    bool yuv = false;
    UINT row = tt_mf_video_stride(fourcc, width, &yuv);
    if (!row || (bottom_up && yuv)) return MF_E_INVALIDMEDIATYPE;
    uint64_t total_rows = mfx_is_planar420(fourcc) ? ((uint64_t)height + (height / 2u)) : (uint64_t)height;
    uint64_t total_bytes64 = 0, end64 = 0;
    if (!tt::checked_mul<uint64_t>(row, total_rows, &total_bytes64) || total_bytes64 > 0x7FFFFFFFu ||
        !tt::checked_add<uint64_t>(offset, total_bytes64, &end64))
        return E_INVALIDARG;
    DWORD max_len = 0;
    HRESULT hr;
    { tt::AppCall app; hr = mb->GetMaxLength(&max_len); }
    if (hr < 0) return hr;
    if (end64 > max_len) return MF_E_BUFFERTOOSMALL;
    { tt::AppCall app; mb->AddRef(); }
    auto *ref = new (std::nothrow) GuestObjRef<IMFMediaBuffer_>(mb);
    if (!ref) { tt::AppCall app; mb->Release(); return E_OUTOFMEMORY; }
    auto *b2d = new (std::nothrow) TwoDOnOneDBuffer(ref, offset, row, height, (DWORD)total_bytes64, bottom_up != 0);
    if (!b2d) { ref->drop(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IMFMediaBuffer_ *>(b2d)))) { b2d->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateDXGICrossAdapterBuffer(const GUID *riid, void *surf, DWORD subres, BOOL bottom_up, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g) || !surf) return E_INVALIDARG;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(const GUID *, void *, DWORD, BOOL, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateDXGISurfaceBuffer");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&g, surf, subres, bottom_up, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateSharedMemoryMediaBufferFromMediaType(void *mt, DWORD a2, DWORD a3, DWORD a4, DWORD a5, DWORD a6, DWORD a7, void **out)
{
    (void)a5; (void)a6; (void)a7;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (!mt || !tt_probe_com_iface(mt, 34, true)) return E_INVALIDARG;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void *, LONGLONG, DWORD, DWORD, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateMediaBufferFromMediaType");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(mt, (LONGLONG)a2, a3, a4, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MFCreateWICBitmapBuffer(const GUID *riid, void *bmp, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!bmp) return E_POINTER;
    auto *unk = static_cast<tt::IUnknown *>(bmp);
    if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
    if (!(g == tt_mfx_iface::IID_IWICBitmap_mfx || g == tt_mfx_iface::IID_IWICBitmapSource_mfx))
        return E_INVALIDARG;
    tt_mfx_iface::IWICBitmapSource_mfx *src = nullptr;
    HRESULT hr = with_sg(tt_mfx_iface::IID_IWICBitmapSource_mfx, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&src); });
    if (hr < 0 || !src) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(src, 8, true)) {
        tt::com_release_safe(src);
        return E_INVALIDARG;
    }
    tt::UnwindUndo src_undo(src, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt_mfx_iface::IWICBitmapSource_mfx *)p); });
    UINT w = 0, h = 0;
    GUID pf = {};
    { tt::AppCall app; hr = src->GetSize(&w, &h); if (hr >= 0) hr = src->GetPixelFormat(&pf); }
    if (hr < 0 || w == 0 || h == 0) { src_undo.end(); tt::com_release_safe(src); return hr < 0 ? hr : E_INVALIDARG; }
    DWORD fourcc = 0;
    if (pf == tt_mfx_iface::WICPixelFormat32bppBGRA_mfx || pf == tt_mfx_iface::WICPixelFormat32bppPBGRA_mfx) fourcc = 21u; /* D3DFMT_A8R8G8B8 */
    else if (pf == tt_mfx_iface::WICPixelFormat32bppBGR_mfx) fourcc = 22u; /* D3DFMT_X8R8G8B8 */
    else if (pf == tt_mfx_iface::WICPixelFormat24bppBGR_mfx) fourcc = 20u; /* D3DFMT_R8G8B8 */
    else if (pf == tt_mfx_iface::WICPixelFormat16bppBGR565_mfx) fourcc = 23u; /* D3DFMT_R5G6B5 */
    else { src_undo.end(); tt::com_release_safe(src); return MF_E_INVALIDMEDIATYPE; }
    IMFMediaBuffer_ *buf = nullptr;
    hr = tt_mf_create_2d_buffer(w, h, fourcc, false, &buf);
    if (hr < 0 || !buf) { src_undo.end(); tt::com_release_safe(src); return hr < 0 ? hr : E_OUTOFMEMORY; }
    tt::UnwindUndo buf_undo(buf, [](void *p) { if (p && !tt_unwind_ending) ((IMFMediaBuffer_ *)p)->Release(); });
    tt_mfx_iface::IMF2DBuffer_mfx *b2d = nullptr;
    hr = buf->QueryInterface(tt_mfx_iface::IID_IMF2DBuffer_mfx, (void **)&b2d);
    if (hr >= 0 && b2d) {
        tt::UnwindUndo b2d_undo(b2d, [](void *p) { if (p && !tt_unwind_ending) ((tt_mfx_iface::IMF2DBuffer_mfx *)p)->Release(); });
        BYTE *scan0 = nullptr;
        LONG pitch = 0;
        hr = b2d->Lock2D(&scan0, &pitch);
        if (hr >= 0) {
            tt::UnwindUndo lk_undo(b2d, [](void *p) { if (p && !tt_unwind_ending) ((tt_mfx_iface::IMF2DBuffer_mfx *)p)->Unlock2D(); });
            uint64_t cb64 = 0;
            if (scan0 && pitch > 0 && tt::checked_mul<uint64_t>((uint64_t)pitch, h, &cb64) && cb64 <= 0x7FFFFFFFu) {
                { tt::AppCall app; hr = src->CopyPixels(nullptr, (UINT)pitch, (UINT)cb64, scan0); }
            } else {
                hr = E_INVALIDARG;
            }
            lk_undo.end();
            b2d->Unlock2D();
            if (hr >= 0) hr = buf->SetCurrentLength((DWORD)cb64);
        }
        b2d_undo.end();
        b2d->Release();
    } else if (hr >= 0) {
        hr = E_NOINTERFACE;
    }
    src_undo.end();
    tt::com_release_safe(src);
    buf_undo.end();
    if (hr < 0) { buf->Release(); return hr; }
    if (!tt_poke(out, static_cast<void *>(buf))) { buf->Release(); return E_POINTER; }
    return S_OK;
}

class WicDecoderProxyObj final : public Attributes<WicDecoderProxyObj, IMFAttributes_> {
    LONG own_refs_ = 1;
    GuestObjRef<tt::IUnknown> *fac_;
public:
    explicit WicDecoderProxyObj(GuestObjRef<tt::IUnknown> *f) : fac_(f) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WicDecoderProxyObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        if (auto *f = self->fac_) {
            self->fac_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            f->drop();
        }
        while (!self->items_.empty()) {
            auto &v = self->items_.back().second;
            tt_mfattr::UnkBox *ub = (v.vt == tt_mfattr::T_UNKNOWN) ? v.unk_box : nullptr;
            v.unk_box = nullptr;
            v.vt = 0;
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (ub) ub->unpin();
        }
        cont.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(WicDecoderProxyObj *p) { destroy(p); }
    ~WicDecoderProxyObj()
    {
        fac_ = nullptr;
        for (auto &it : items_) {
            if (it.second.vt == tt_mfattr::T_UNKNOWN) { it.second.unk_box = nullptr; it.second.vt = 0; }
        }
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_wic_cold(WicDecoderProxyObj *self, const GUID *piid, void **out)
    {
        if (!self->fac_) return E_NOINTERFACE;
        tt::CallRefs refs;
        self->fac_->grab();
        refs.hold(self->fac_, [](void *q) { static_cast<GuestObjRef<tt::IUnknown> *>(q)->drop(); });
        void *res = nullptr;
        HRESULT hr = with_sg(*piid, [&](const GUID &g) { tt::AppCall app; return self->fac_->ptr->QueryInterface(g, &res); });
        if (hr >= 0 && !tt::com_poke_ptr_ms(out, res)) {
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (__builtin_expect(g == tt_mfx_iface::IID_IWICImagingFactory_mfx || g == tt_mfx_iface::IID_IWICImagingFactory2_mfx, 0))
            return qi_wic_cold(this, &g, out);
        return qi(g, out, { &IID_IMFAttributes });
    }
};

class StagingSurfaceWrapperObj final : public tt::Com<StagingSurfaceWrapperObj, IMFMediaBuffer_> {
    struct TwoD final : tt_mfx_iface::IMF2DBuffer_mfx {
        StagingSurfaceWrapperObj *o;
        explicit TwoD(StagingSurfaceWrapperObj *owner) : o(owner) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Lock2D(BYTE **scan0, LONG *pitch) override { return o->lock_2d(scan0, pitch); }
        HRESULT WINAPI TT_NOSP Unlock2D() override { return o->Unlock(); }
        HRESULT WINAPI GetScanline0AndPitch(BYTE **scan0, LONG *pitch) override { return o->lock_2d(scan0, pitch); }
        HRESULT WINAPI IsContiguousFormat(BOOL *c) override { return (c && mfx_poke_u32(c, (uint32_t)TRUE)) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetContiguousLength(DWORD *len) override { return o->GetMaxLength(len); }
        HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) override
        {
            if (!dst) return E_POINTER;
            if (len < o->max_len_) return E_INVALIDARG;
            if (o->max_len_ && !tt_mem_writable(dst, o->max_len_)) return E_POINTER;
            BYTE *m = nullptr;
            {
                tt::SysvScopedLock l(o->lock_);
                if (!o->ensure_buf_locked()) return E_OUTOFMEMORY;
                m = o->mem_;
            }
            if (o->max_len_ && m && !tt_poke_copy(dst, m, o->max_len_)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) override
        {
            if (!src) return E_POINTER;
            DWORD n = std::min(len, o->max_len_);
            if (n && !tt_mem_readable(src, n)) return E_POINTER;
            BYTE *m = nullptr;
            {
                tt::SysvScopedLock l(o->lock_);
                if (!o->ensure_buf_locked()) return E_OUTOFMEMORY;
                m = o->mem_;
            }
            if (n && m && !tt_peek_copy(m, src, n)) return E_POINTER;
            {
                tt::SysvScopedLock l(o->lock_);
                o->cur_len_ = n;
            }
            return S_OK;
        }
    };
    struct Dxgi final : tt_mfx_iface::IMFDXGIBuffer_mfx {
        StagingSurfaceWrapperObj *o;
        explicit Dxgi(StagingSurfaceWrapperObj *owner) : o(owner) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetResource(const GUID &riid, void **ppv) override
        {
            if (!tt::com_clear(ppv)) return E_POINTER;
            GUID r{};
            if (!tt_probe_guid_ref(riid, &r)) return E_INVALIDARG;
            if (!o->res_) return E_NOINTERFACE;
            tt::CallRefs refs;
            o->res_->grab();
            refs.hold(o->res_, [](void *q) { static_cast<GuestObjRef<tt::IUnknown> *>(q)->drop(); });
            void *res = nullptr;
            HRESULT hr = with_sg(r, [&](const GUID &g) { tt::AppCall app; return o->res_->ptr->QueryInterface(g, &res); });
            if (hr >= 0 && !tt::com_poke_ptr_ms(ppv, res)) {
                if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI GetSubresourceIndex(UINT *idx) override
        {
            return (idx && tt::com_poke_u32_ms(idx, 0u)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetUnknown(const GUID &guid, const GUID &riid, void **ppv) override
        {
            if (!tt::com_clear(ppv)) return E_POINTER;
            GUID g{}, r{};
            if (!tt_probe_guid_ref(guid, &g) || !tt_probe_guid_ref(riid, &r)) return E_INVALIDARG;
            GuestObjRef<tt::IUnknown> *found = nullptr;
            {
                tt::SysvScopedLock l(o->lock_);
                for (auto &kv : o->unk_map_) {
                    if (kv.first == g) { found = kv.second; found->grab(); break; }
                }
            }
            if (!found) return MF_E_NOT_FOUND;
            tt::CallRefs refs;
            refs.hold(found, [](void *q) { static_cast<GuestObjRef<tt::IUnknown> *>(q)->drop(); });
            void *res = nullptr;
            HRESULT hr = with_sg(r, [&](const GUID &g2) { tt::AppCall app; return found->ptr->QueryInterface(g2, &res); });
            if (hr >= 0 && !tt::com_poke_ptr_ms(ppv, res)) {
                if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI SetUnknown(const GUID &guid, tt::IUnknown *u) override
        {
            GUID g{};
            if (!tt_probe_guid_ref(guid, &g)) return E_INVALIDARG;
            tt::CallRefs refs;
            o->AddRef();
            refs.hold(static_cast<IMFMediaBuffer_ *>(o));
            GuestObjRef<tt::IUnknown> *nr = nullptr;
            if (u) {
                if (!tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
                { tt::AppCall app; u->AddRef(); }
                refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                nr = new (std::nothrow) GuestObjRef<tt::IUnknown>(u);
                if (!nr) return E_OUTOFMEMORY;
                refs.give(u);
            }
            GuestObjRef<tt::IUnknown> *old = nullptr;
            bool oom = false;
            {
                tt::SysvScopedLock l(o->lock_);
                for (auto it = o->unk_map_.begin(); it != o->unk_map_.end(); ++it) {
                    if (it->first == g) {
                        old = it->second;
                        if (nr) it->second = nr; else o->unk_map_.erase(it);
                        nr = nullptr;
                        break;
                    }
                }
                if (nr) {
                    if (tt::try_vec_grow(o->unk_map_, o->unk_map_.size() + 1u)) {
                        o->unk_map_.push_back({ g, nr });
                        nr = nullptr;
                    } else {
                        oom = true;
                    }
                }
            }
            if (nr) nr->drop();
            if (old) old->drop();
            return oom ? E_OUTOFMEMORY : S_OK;
        }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GuestObjRef<tt::IUnknown> *res_;
    DWORD stride_, height_, max_len_, cur_len_ = 0;
    BYTE *mem_ = nullptr;
    std::vector<std::pair<GUID, GuestObjRef<tt::IUnknown> *>> unk_map_;
    TwoD twod_{ this };
    Dxgi dxgi_{ this };
    bool ensure_buf_locked()
    {
        if (mem_ || !max_len_) return true;
        if (!tt::can_alloc_hw(max_len_)) return false;
        mem_ = (BYTE *)calloc(1, max_len_);
        return mem_ != nullptr;
    }
    LONG own_refs_ = 1;
public:
    StagingSurfaceWrapperObj(GuestObjRef<tt::IUnknown> *res, DWORD stride, DWORD height, DWORD max_len)
        : res_(res), stride_(stride), height_(height), max_len_(max_len) {}
    ~StagingSurfaceWrapperObj()
    {
        free(mem_);
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StagingSurfaceWrapperObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->unk_map_.empty()) {
            auto *u = self->unk_map_.back().second;
            self->unk_map_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (u) u->drop();
        }
        if (auto *r = self->res_) {
            self->res_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            r->drop();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == tt_mfx_iface::IID_IMF2DBuffer_mfx) { AddRef(); return tt_com_qi_publish_ref(out, &twod_, &twod_); }
        if (g == tt_mfx_iface::IID_IMFDXGIBuffer_mfx) { AddRef(); return tt_com_qi_publish_ref(out, &dxgi_, &dxgi_); }
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    HRESULT lock_2d(BYTE **scan0, LONG *pitch)
    {
        if (!scan0 || !pitch || !tt_mem_writable(scan0, sizeof *scan0) || !tt_mem_writable(pitch, sizeof *pitch)) return E_POINTER;
        BYTE *m = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!ensure_buf_locked()) return E_OUTOFMEMORY;
            m = mem_;
        }
        if (!mfx_poke_ptr(scan0, m) || !mfx_poke_u32(pitch, stride_)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Lock(BYTE **buf, DWORD *max_len, DWORD *cur_len) override
    {
        if (!buf || !tt_mem_writable(buf, sizeof *buf)) return E_POINTER;
        if (max_len && !tt_mem_writable(max_len, sizeof *max_len)) return E_POINTER;
        if (cur_len && !tt_mem_writable(cur_len, sizeof *cur_len)) return E_POINTER;
        BYTE *m = nullptr;
        DWORD cl = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!ensure_buf_locked()) return E_OUTOFMEMORY;
            m = mem_;
            cl = cur_len_;
        }
        if ((max_len && !tt::com_poke_u32_ms(max_len, max_len_)) ||
            (cur_len && !tt::com_poke_u32_ms(cur_len, cl)) ||
            !mfx_poke_ptr(buf, m))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { return S_OK; }
    HRESULT WINAPI GetCurrentLength(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof *n)) return E_POINTER;
        DWORD cl = 0;
        {
            tt::ScopedLock l(lock_);
            cl = cur_len_;
        }
        return tt::com_poke_u32_ms(n, cl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentLength(DWORD n) override
    {
        if (n > max_len_) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        cur_len_ = n;
        return S_OK;
    }
    HRESULT WINAPI GetMaxLength(DWORD *n) override
    {
        return (n && tt::com_poke_u32_ms(n, max_len_)) ? S_OK : E_POINTER;
    }
};

static __attribute__((noinline, used)) bool mfx_poke_bool(BOOL *p, BOOL v) { return tt_poke(p, v); }

class SocketByteStream final : public tt::Com<SocketByteStream, IMFByteStream_> {
    struct IoRes final : tt::LiveCom<IoRes, tt::IUnknown> {
        ULONG transferred = 0;
        explicit IoRes(ULONG n) : transferred(n) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
    };
    struct ProxyTearOff final : IMFNetProxyLocator_ {
        SocketByteStream *o;
        explicit ProxyTearOff(SocketByteStream *owner) : o(owner) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI FindFirstProxy(const WCHAR *h, const WCHAR *u, BOOL r) override { ProxyLocator *p = o->ensure_proxy(); return p ? p->FindFirstProxy(h, u, r) : E_OUTOFMEMORY; }
        HRESULT WINAPI FindNextProxy() override { ProxyLocator *p = o->ensure_proxy(); return p ? p->find_next_proxy_impl<true>() : E_OUTOFMEMORY; }
        HRESULT WINAPI RegisterProxyResult(HRESULT hr) override { ProxyLocator *p = o->ensure_proxy(); return p ? p->register_proxy_result_impl<true>(hr) : E_OUTOFMEMORY; }
        HRESULT WINAPI GetCurrentProxy(WCHAR *b, DWORD *c) override { ProxyLocator *p = o->ensure_proxy(); return p ? p->GetCurrentProxy(b, c) : E_OUTOFMEMORY; }
        HRESULT WINAPI Clone(IMFNetProxyLocator_ **out) override { ProxyLocator *p = o->ensure_proxy(); return p ? p->Clone(out) : E_OUTOFMEMORY; }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    SOCKET_mfx sock_;
    bool owns_sock_;
    bool closed_ = false;
    bool eof_ = false;
    ProxyLocator *proxy_ = nullptr;
    ProxyTearOff proxy_iface_{ this };
    ProxyLocator *ensure_proxy()
    {
        tt::SysvScopedLock l(lock_);
        if (!proxy_) proxy_ = new (std::nothrow) ProxyLocator(u"");
        return proxy_;
    }
public:
    SocketByteStream(SOCKET_mfx s, bool owns) : sock_(s), owns_sock_(owns) {}
    ~SocketByteStream()
    {
        if (owns_sock_ && !closed_ && sock_ != INVALID_SOCKET_) ws2().closesocket(sock_);
        if (proxy_) proxy_->Release();
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_proxy_cold(SocketByteStream *self, void **out)
    {
        if (!self->ensure_proxy()) return E_OUTOFMEMORY;
        self->AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFNetProxyLocator_ *>(&self->proxy_iface_), static_cast<IMFByteStream_ *>(self));
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (__builtin_expect(g == IID_IMFNetProxyLocator, 0))
            return qi_proxy_cold(this, out);
        return qi(g, out, { &IID_IMFByteStream });
    }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override
    {
        return (caps && tt::com_poke_u32_ms(caps, 1u /* READABLE */ | 2u /* WRITABLE */ | 0x20u /* IS_REMOTE */)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetLength(QWORD *len) override { return (len && mfx_poke_u64(len, (QWORD)0)) ? E_NOTIMPL : E_POINTER; }
    HRESULT WINAPI SetLength(QWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(QWORD *pos) override { return (pos && mfx_poke_u64(pos, (QWORD)0)) ? E_NOTIMPL : E_POINTER; }
    HRESULT WINAPI SetCurrentPosition(QWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        if (!eos || !tt_mem_writable(eos, sizeof *eos)) return E_POINTER;
        BOOL v;
        {
            tt::SysvScopedLock l(lock_);
            v = (closed_ || eof_) ? TRUE : FALSE;
        }
        return mfx_poke_bool(eos, v) ? S_OK : E_POINTER;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT read_impl(BYTE *buf, ULONG n, ULONG *got)
    {
        using Lock = std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock>;
        if (got && !tt::com_poke_u32_ms(got, 0u)) return E_POINTER;
        if (n && (!buf || !tt_mem_writable(buf, n))) return E_POINTER;
        SOCKET_mfx s;
        {
            Lock l(lock_);
            if (closed_) return MF_E_SHUTDOWN;
            s = sock_;
        }
        if (!n) return S_OK;
        auto fn_recv = (int (WINAPI *)(SOCKET_mfx, char *, int, int))tt_mfx_fn("ws2_32", "recv");
        if (!fn_recv) return E_FAIL;
        int want = n > 0x7FFFFFFFu ? 0x7FFFFFFF : (int)n;
        int r = fn_recv(s, (char *)buf, want, 0);
        if (r < 0) return wsa_error();
        if (r == 0) { Lock l(lock_); eof_ = true; }
        if (got && !tt::com_poke_u32_ms(got, (ULONG)r)) return E_POINTER;
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override { return read_impl<false>(buf, n, got); }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_POINTER;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG got = 0;
        HRESULT hr = read_impl<true>(buf, n, &got);
        auto *io = new (std::nothrow) IoRes(got);
        if (!io) return E_OUTOFMEMORY;
        if (!io->publish()) { io->Release(); return E_OUTOFMEMORY; }
        IMFAsyncResult_ *res = nullptr;
        HRESULT rhr = tt_mf_create_async_result(io, cb, state, &res);
        io->Release();
        if (rhr < 0) return rhr;
        res->SetStatus(hr);
        tt_mf_invoke(res);
        res->Release();
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override
    {
        if (!r || !got || !tt::com_poke_u32_ms(got, 0u)) return E_POINTER;
        if (!tt_probe_com_iface(r, 8, true)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = r->GetStatus(); }
        if (hr < 0) return hr;
        tt::IUnknown *u = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = r->GetObject(&u); }
        if (ghr >= 0 && u) {
            IoRes *raw = nullptr;
            {
                auto &ls = IoRes::live();
                tt::SysvScopedLock l(ls.lock);
                auto it = ls.map.find(u);
                if (it != ls.map.end() && it->second->try_addref()) raw = it->second;
            }
            tt::ComPtr<IoRes> io(raw);
            tt::com_release_safe(u);
            if (io && !tt::com_poke_u32_ms(got, io->transferred)) return E_POINTER;
        }
        return S_OK;
    }
    template <bool Sysv = false> [[gnu::always_inline]] HRESULT write_impl(const BYTE *buf, ULONG n, ULONG *wr)
    {
        if (wr && !tt::com_poke_u32_ms(wr, 0u)) return E_POINTER;
        if (n && (!buf || !tt_mem_readable(buf, n))) return E_POINTER;
        SOCKET_mfx s;
        {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
            if (closed_) return MF_E_SHUTDOWN;
            s = sock_;
        }
        if (!n) return S_OK;
        auto fn_send = (int (WINAPI *)(SOCKET_mfx, const char *, int, int))tt_mfx_fn("ws2_32", "send");
        if (!fn_send) return E_FAIL;
        int want = n > 0x7FFFFFFFu ? 0x7FFFFFFF : (int)n;
        int r = fn_send(s, (const char *)buf, want, 0);
        if (r < 0) return wsa_error();
        if (wr && !tt::com_poke_u32_ms(wr, (ULONG)r)) return E_POINTER;
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *wr) override { return write_impl<false>(buf, n, wr); }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_POINTER;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG wr = 0;
        HRESULT hr = write_impl<true>(buf, n, &wr);
        auto *io = new (std::nothrow) IoRes(wr);
        if (!io) return E_OUTOFMEMORY;
        if (!io->publish()) { io->Release(); return E_OUTOFMEMORY; }
        IMFAsyncResult_ *res = nullptr;
        HRESULT rhr = tt_mf_create_async_result(io, cb, state, &res);
        io->Release();
        if (rhr < 0) return rhr;
        res->SetStatus(hr);
        tt_mf_invoke(res);
        res->Release();
        return S_OK;
    }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *wr) override { return EndRead(r, wr); }
    HRESULT WINAPI TT_NOSP Seek(int, LONGLONG, DWORD, QWORD *pos) override
    {
        if (pos) (void)mfx_poke_u64(pos, (QWORD)0);
        return E_NOTIMPL;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
    HRESULT WINAPI Close() override
    {
        SOCKET_mfx to_close = INVALID_SOCKET_;
        {
            tt::ScopedLock l(lock_);
            if (closed_) return S_OK;
            closed_ = true;
            if (owns_sock_) { to_close = sock_; sock_ = INVALID_SOCKET_; }
        }
        if (to_close != INVALID_SOCKET_) ws2().closesocket(to_close);
        return S_OK;
    }
};

static WINAPI HRESULT tt_MFCreateWICDecoderProxy(void *a1, void *a2, void *a3, void *a4, void *a5, void **out)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    if (!tt::com_clear(out)) return E_POINTER;
    tt::IUnknown *fac = nullptr;
    if (a1) {
        auto *u = static_cast<tt::IUnknown *>(a1);
        if (tt_probe_com_iface(u, 3, true)) {
            HRESULT qhr = with_sg(tt_mfx_iface::IID_IWICImagingFactory_mfx, [&](const GUID &g) { tt::AppCall app; return u->QueryInterface(g, (void **)&fac); });
            if (qhr < 0) fac = nullptr;
        }
    }
    if (!fac) {
        auto wic_create = (HRESULT (WINAPI *)(UINT, void **))tt_mfx_fn("windowscodecs", "WICCreateImagingFactory_Proxy");
        if (!wic_create) return E_NOTIMPL;
        HRESULT hr = wic_create(0x236u /* WINCODEC_SDK_VERSION2 */, (void **)&fac);
        if (hr < 0 || !fac) return hr < 0 ? hr : E_FAIL;
    }
    auto *ref = new (std::nothrow) GuestObjRef<tt::IUnknown>(fac);
    if (!ref) { tt::com_release_safe(fac); return E_OUTOFMEMORY; }
    auto *proxy = new (std::nothrow) WicDecoderProxyObj(ref);
    if (!proxy) { ref->drop(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(proxy))) { proxy->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateMuxStreamAttributes(void *a1, void **out)
{
    (void)a1;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void **, UINT32))tt_cached_builtin(&s_fn, "mfplat", "MFCreateAttributes");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&res, 4);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateMuxStreamMediaType(void *a1, void **out)
{
    (void)a1;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateMediaType");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateMuxStreamSample(void *a1, void **out)
{
    (void)a1;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateSample");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MFCreateMediaTypeFromProperties(void *props, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!props) return E_POINTER;
    auto *unk = static_cast<tt::IUnknown *>(props);
    if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(IMFMediaType_ **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateMediaType");
    if (!fn) return E_NOTIMPL;
    tt::CallRefs refs;
    auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
    IMFMediaType_ *mt = nullptr;
    HRESULT hr = fn(&mt);
    if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
    hold_c(mt);
    IPropertyStore_mfx *ps = nullptr;
    hr = with_sg(IID_IPropertyStore_mf, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&ps); });
    if (hr >= 0 && ps) {
        hold_c(ps);
        if (tt_probe_com_iface(ps, 8, true)) {
            DWORD cnt = 0;
            { tt::AppCall app; hr = ps->GetCount(&cnt); }
            if (hr >= 0) {
                auto *pv = static_cast<PROPVARIANT *>(tt_heap_alloc(sizeof(PROPVARIANT), true));
                if (!pv) return E_OUTOFMEMORY;
                tt::UnwindUndo pv_undo(pv, [](void *x) {
                    if (tt_unwind_ending) return;
                    auto *p = static_cast<PROPVARIANT *>(x);
                    PROPVARIANT local = *p;
                    tt_heap_free(p);
                    tt_PropVariantClear(&local);
                });
                for (DWORD i = 0; i < cnt; i++) {
                    PROPERTYKEY pk{};
                    *pv = {};
                    HRESULT ihr;
                    { tt::AppCall app; ihr = ps->GetAt(i, &pk); if (ihr >= 0) ihr = ps->GetValue(pk, pv); }
                    if (ihr >= 0) {
                        mt->SetItem(pk.fmtid, *pv);
                        PROPVARIANT local = *pv;
                        *pv = {};
                        tt_PropVariantClear(&local);
                    }
                }
                pv_undo.end();
                tt_heap_free(pv);
            }
        }
        refs.undo(ps);
    }
    if (!tt_poke(out, static_cast<void *>(mt))) return E_POINTER;
    refs.give(mt);
    return S_OK;
}

static WINAPI HRESULT tt_MFCreatePropertiesFromMediaType(void *mt, const GUID *riid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!mt) return E_POINTER;
    GUID want_iid = {};
    if (!riid || !tt_peek_copy(&want_iid, riid, sizeof want_iid)) return E_INVALIDARG;
    auto *attrs = static_cast<IMFAttributes_ *>(mt);
    if (!tt_probe_com_iface(attrs, 32, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IPropertyStore_mfx *ps = nullptr;
    HRESULT hr = tt_mfx_create_property_store(&ps);
    if (hr < 0 || !ps) return hr < 0 ? hr : E_OUTOFMEMORY;
    refs.hold(ps, [](void *q) { static_cast<IPropertyStore_mfx *>(q)->Release(); });
    struct Stage {
        UINT32 cnt;
        GUID key;
        PROPVARIANT pv;
    };
    auto *st = static_cast<Stage *>(tt_heap_alloc(sizeof(Stage), true));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, [](void *x) {
        if (tt_unwind_ending) return;
        auto *s = static_cast<Stage *>(x);
        PROPVARIANT local = s->pv;
        tt_heap_free(s);
        tt_PropVariantClear(&local);
    });
    { tt::AppCall app; hr = attrs->GetCount(&st->cnt); }
    UINT32 cnt = st->cnt;
    for (UINT32 i = 0; hr >= 0 && i < cnt; i++) {
        st->key = {};
        st->pv = {};
        HRESULT ihr;
        { tt::AppCall app; ihr = attrs->GetItemByIndex(i, &st->key, &st->pv); }
        if (ihr >= 0) {
            PROPERTYKEY pk{ st->key, 0 };
            ps->SetValue(pk, st->pv);
            PROPVARIANT local = st->pv;
            st->pv = {};
            tt_PropVariantClear(&local);
        }
    }
    st_undo.back();
    st_undo.end();
    tt_heap_free(st);
    if (hr >= 0) {
        void *res = nullptr;
        hr = ps->QueryInterface(want_iid, &res);
        if (hr >= 0 && !tt_poke(out, res)) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
    }
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateMFByteStreamOnIStreamWithFlags(void *istream, DWORD flags, void **out)
{
    (void)flags;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void *, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateMFByteStreamOnStream");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(istream, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MFCreateReusableByteStream(void *bs, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (!bs) return E_POINTER;
    auto *src = static_cast<IMFByteStream_ *>(bs);
    if (!tt_probe_com_iface(src, 18, true)) return E_INVALIDARG;
    { tt::AppCall app; src->AddRef(); }
    auto *ref = new (std::nothrow) GuestObjRef<IMFByteStream_>(src);
    if (!ref) { tt::AppCall app; src->Release(); return E_OUTOFMEMORY; }
    auto *r = new (std::nothrow) ReusableByteStream(ref);
    if (!r) { ref->drop(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IMFByteStream_ *>(r)))) { r->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateReusableByteStreamWithSharedLock(void *bs, void *lock, void **out)
{ (void)lock; return tt_MFCreateReusableByteStream(bs, out); }

static WINAPI HRESULT tt_MFCreateFileFromHandle(DWORD mode, DWORD open_mode, DWORD flags, HANDLE h, void *a5, void **out)
{
    (void)open_mode; (void)flags; (void)a5;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!h || h == (HANDLE)(intptr_t)-1) return E_INVALIDARG;
    auto gcp = (HANDLE (WINAPI *)())tt_mfx_fn("kernel32", "GetCurrentProcess");
    auto dh = (BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD))tt_mfx_fn("kernel32", "DuplicateHandle");
    if (!gcp || !dh) return E_FAIL;
    HANDLE cur = gcp(), dup = nullptr;
    if (!dh(cur, h, cur, &dup, 0, FALSE, 2u /* DUPLICATE_SAME_ACCESS */) || !dup)
        return E_HANDLE_;
    DWORD caps = 0x4u /* MFBYTESTREAM_IS_SEEKABLE */;
    if (mode == 1u /* MF_ACCESSMODE_READ */) caps |= 0x1u;
    else if (mode == 2u /* MF_ACCESSMODE_WRITE */) caps |= 0x2u;
    else caps |= 0x3u; /* READWRITE */
    auto *bs = new (std::nothrow) HandleByteStream(dup, caps);
    if (!bs) {
        auto ch = (BOOL (WINAPI *)(HANDLE))tt_mfx_fn("kernel32", "CloseHandle");
        if (ch) ch(dup);
        return E_OUTOFMEMORY;
    }
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(static_cast<IMFByteStream_ *>(bs)))) { bs->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateMediaEventResult(void *ev, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void *, void *, void *, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateAsyncResult");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(ev, nullptr, nullptr, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFCreateSourceResolverInternal(void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateSourceResolver");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}

static WINAPI TT_NOSP HRESULT tt_MFCombineSamples(void *dst, void *src, DWORD flags, DWORD *out_flags)
{
    (void)flags;
    if (out_flags && !tt::com_poke_u32_ms(out_flags, 0u)) return E_POINTER;
    if (!dst || !src) return E_POINTER;
    auto *sdst = static_cast<IMFSample_ *>(dst);
    auto *ssrc = static_cast<IMFSample_ *>(src);
    if (!tt_probe_com_iface(sdst, 43, true) || !tt_probe_com_iface(ssrc, 43, true)) return E_INVALIDARG;
    DWORD cnt = 0;
    HRESULT hr;
    { tt::AppCall app; hr = ssrc->GetBufferCount(&cnt); }
    if (hr < 0) return hr;
    tt::CallRefs refs;
    for (DWORD i = 0; i < cnt; i++) {
        IMFMediaBuffer_ *b = nullptr;
        { tt::AppCall app; hr = ssrc->GetBufferByIndex(i, &b); }
        if (hr < 0 || !b) return hr < 0 ? hr : E_FAIL;
        refs.hold(b, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
        if (!tt_probe_com_iface(b, 3, true)) return E_INVALIDARG;
        { tt::AppCall app; hr = sdst->AddBuffer(b); }
        refs.undo(b);
        if (hr < 0) return hr;
    }
    LONGLONG d1 = 0, d2 = 0;
    HRESULT hr1, hr2;
    { tt::AppCall app; hr1 = sdst->GetSampleDuration(&d1); hr2 = ssrc->GetSampleDuration(&d2); }
    if (hr1 >= 0 && hr2 >= 0) {
        LONGLONG sum = (LONGLONG)((uint64_t)d1 + (uint64_t)d2);
        tt::AppCall app;
        sdst->SetSampleDuration(sum);
    }
    if (out_flags && !tt::com_poke_u32_ms(out_flags, cnt ? 1u : 0u)) return E_POINTER;
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_MFSplitSample(void *src, void *cb, DWORD flags, void *ctx)
{
    (void)flags;
    if (!src || !cb) return E_POINTER;
    auto *ssrc = static_cast<IMFSample_ *>(src);
    if (!tt_probe_com_iface(ssrc, 43, true) || !tt_code_callable(cb)) return E_INVALIDARG;
    auto pfn = (HRESULT (WINAPI *)(IMFSample_ *, void *))cb;
    static void *s_cs;
    auto create_sample = (HRESULT (WINAPI *)(IMFSample_ **))tt_cached_builtin(&s_cs, "mfplat", "MFCreateSample");
    if (!create_sample) return E_FAIL;
    DWORD cnt = 0;
    HRESULT hr;
    { tt::AppCall app; hr = ssrc->GetBufferCount(&cnt); }
    if (hr < 0) return hr;
    LONGLONG ts = 0;
    bool has_ts = false;
    { tt::AppCall app; has_ts = (ssrc->GetSampleTime(&ts) >= 0); }
    for (DWORD i = 0; i < cnt; i++) {
        IMFMediaBuffer_ *b = nullptr;
        { tt::AppCall app; hr = ssrc->GetBufferByIndex(i, &b); }
        if (hr < 0 || !b) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(b, 3, true)) return E_INVALIDARG;
        tt::UnwindUndo b_undo(b, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((IMFMediaBuffer_ *)p); });
        IMFSample_ *sub = nullptr;
        hr = create_sample(&sub);
        if (hr < 0 || !sub) { b_undo.end(); tt::com_release_safe(b); return hr < 0 ? hr : E_OUTOFMEMORY; }
        tt::UnwindUndo sub_undo(sub, [](void *p) { if (p && !tt_unwind_ending) ((IMFSample_ *)p)->Release(); });
        if (has_ts) sub->SetSampleTime(ts);
        hr = sub->AddBuffer(b);
        b_undo.end();
        tt::com_release_safe(b);
        if (hr >= 0) { tt::AppCall app; hr = pfn(sub, ctx); }
        sub_undo.end();
        sub->Release();
        if (hr < 0) return hr;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateByteStreamHandlerAppServiceActivate(void **out)
{ return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateByteStreamHandlerInprocActivate(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    auto *obj = new (std::nothrow) InprocClsidActivate;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateContentDecryptorContext(const GUID *sys_id, void *dev, const void *cfg, void **out)
{ (void)sys_id; (void)dev; (void)cfg; return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateContentProtectionDevice(const GUID *sys_id, void **out)
{ (void)sys_id; return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateEMEStoreObject(void **out)
{ return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateMediaExtensionActivate(const WCHAR *activatable_id, void *cfg, const GUID *riid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!activatable_id || !tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    std::u16string id;
    if (!tt_read_guest_wstr(activatable_id, id) || id.empty()) return E_INVALIDARG;
    tt::IUnknown *cfg_u = nullptr;
    if (cfg) {
        cfg_u = static_cast<tt::IUnknown *>(cfg);
        if (!tt_probe_com_iface(cfg_u, 3, true)) return E_INVALIDARG;
    }
    auto *act = new (std::nothrow) MediaExtensionActivate(std::move(id), cfg_u);
    if (!act) return E_OUTOFMEMORY;
    HRESULT hr = act->QueryInterface(g, out);
    act->Release();
    return hr;
}
static WINAPI HRESULT tt_MFCreateMediaExtensionActivateNoInit(const WCHAR *activatable_id, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!activatable_id) return E_INVALIDARG;
    std::u16string id;
    if (!tt_read_guest_wstr(activatable_id, id) || id.empty()) return E_INVALIDARG;
    auto *obj = new (std::nothrow) MediaExtensionActivate(std::move(id), nullptr);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateMediaExtensionAppServiceActivate(void **out)
{ return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateMediaExtensionInprocActivate(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    auto *obj = new (std::nothrow) InprocClsidActivate;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateOOPMFTProxy(void *a1, void *a2, void *a3, void **out)
{ (void)a1; (void)a2; (void)a3; return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI HRESULT tt_MFCreateOOPMFTRemote(void *a1, void **out)
{ (void)a1; return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
static WINAPI TT_NOSP HRESULT tt_MFCreateSecureBufferAllocator(void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(const GUID *, void **))tt_cached_builtin(&s_fn, "mfplat", "MFCreateVideoSampleAllocatorEx");
    if (!fn) return E_NOTIMPL;
    void *res = nullptr;
    HRESULT hr = fn(&tt_mfx_iface::IID_IMFVideoSampleAllocatorEx_mfx, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res) == S_OK ? hr : E_POINTER;
}
extern HRESULT tt_mf_create_dxgi_buffer(tt::IUnknown *texture, UINT sub, bool bottom_up, IMFMediaBuffer_ **out);
static WINAPI HRESULT tt_MFCreateStagingSurfaceWrapper(void *a1, void *a2, void **out)
{
    (void)a2;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!a1) return E_POINTER;
    auto *unk = static_cast<tt::IUnknown *>(a1);
    if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
    /* Win11 26100 (Wave F9 / #40b): staging surface wrapper requires IDXGISurface (E_NOINTERFACE on ID3D11Texture2D-only mocks). */
    tt::IUnknown *dxgi_surf = nullptr;
    HRESULT shr = with_sg(tt_mfx_iface::IID_IDXGISurface_mfx, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&dxgi_surf); });
    if (shr < 0 || !dxgi_surf) return shr < 0 ? shr : E_NOINTERFACE;
    tt::CallRefs surf_refs;
    surf_refs.hold(dxgi_surf, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    /* Delegate real ID3D11Texture2D objects directly to DxgiBuffer so Lock2D/Lock/ContiguousCopy
     * read and write the actual GPU/staging texture pixels instead of a disconnected shadow buffer. */
    IMFMediaBuffer_ *dxgi_buf = nullptr;
    HRESULT dhr = tt_mf_create_dxgi_buffer(unk, 0, false, &dxgi_buf);
    if (dhr >= 0 && dxgi_buf) {
        if (!tt_poke(out, static_cast<void *>(dxgi_buf))) { dxgi_buf->Release(); return E_POINTER; }
        return S_OK;
    }
    tt_mfx_iface::ID3D11Texture2D_mfx *tex = nullptr;
    HRESULT hr = with_sg(tt_mfx_iface::IID_ID3D11Texture2D_mfx, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&tex); });
    tt::IUnknown *held = tex;
    DWORD stride = 0, height = 1, max_len = 0;
    if (hr >= 0 && tex) {
        if (tt_probe_com_iface(tex, 11, true)) {
            tt_mfx_iface::D3D11_TEXTURE2D_DESC_mfx desc{};
            { tt::AppCall app; tex->GetDesc(&desc); }
            DWORD bpp = 4;
            if (desc.Format == 61 /* R8_UNORM */ || desc.Format == 65 /* A8_UNORM */) bpp = 1;
            else if (desc.Format == 85 /* B5G6R5 */ || desc.Format == 86 /* B5G5R5A1 */ || desc.Format == 49 /* R8G8 */) bpp = 2;
            uint64_t s64 = 0, tot64 = 0;
            if (desc.Width > 0 && desc.Height > 0 &&
                tt::checked_mul<uint64_t>(desc.Width, bpp, &s64) && s64 <= 0x7FFFFFFFu &&
                tt::checked_mul<uint64_t>(s64, desc.Height, &tot64) && tot64 <= 0x7FFFFFFFu) {
                stride = (DWORD)s64;
                height = desc.Height;
                max_len = (DWORD)tot64;
            }
        }
    } else {
        held = dxgi_surf;
        surf_refs.give(dxgi_surf);
    }
    auto *ref = new (std::nothrow) GuestObjRef<tt::IUnknown>(held);
    if (!ref) { tt::com_release_safe(held); return E_OUTOFMEMORY; }
    auto *wrap = new (std::nothrow) StagingSurfaceWrapperObj(ref, stride, height, max_len);
    if (!wrap) { ref->drop(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IMFMediaBuffer_ *>(wrap)))) { wrap->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateTelemetrySession(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void **out)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    auto *obj = new (std::nothrow) TelemetrySessionObj;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(out, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateVideoDecryptorContext(const GUID *sys_id, void *dev, const void *cfg, void **out)
{ (void)sys_id; (void)dev; (void)cfg; return tt::com_clear(out) ? E_NOTIMPL : E_POINTER; }
extern bool tt_mf_sockets_started(void);
static WINAPI HRESULT tt_MFWrapSocket(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void **out)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    /* Win11 26100 (Wave F9 / #40a): requires MFStartup without MFSTARTUP_NOSOCKET before checking args. */
    if (!tt_mf_sockets_started()) return (HRESULT)0xC00D36B0u /* MF_E_PLATFORM_NOT_INITIALIZED */;
    if (!tt::com_clear(out)) return E_POINTER;
    SOCKET_mfx orig = (SOCKET_mfx)(uintptr_t)a1;
    if (orig == INVALID_SOCKET_ || orig == 0) return E_INVALIDARG;
    const Ws2 &ws = ws2();
    if (!ws.ok) return E_FAIL;
    auto fn_gso = (int (WINAPI *)(SOCKET_mfx, int, int, char *, int *))tt_mfx_fn("ws2_32", "getsockopt");
    if (fn_gso) {
        int stype = 0, slen = sizeof(stype);
        if (fn_gso(orig, 0xFFFF /* SOL_SOCKET */, 0x1008 /* SO_TYPE */, (char *)&stype, &slen) != 0)
            return E_INVALIDARG;
    }
    /* Duplicate the socket handle when possible so Close()/Release() never double-close caller's SOCKET */
    SOCKET_mfx wrapped = orig;
    bool owns = false;
    auto fn_dup = (int (WINAPI *)(SOCKET_mfx, DWORD, void *))tt_mfx_fn("ws2_32", "WSADuplicateSocketW");
    auto fn_pid = (DWORD (WINAPI *)(void))tt_mfx_fn("kernel32", "GetCurrentProcessId");
    if (fn_dup && fn_pid) {
        BYTE pi[628] = {}; /* sizeof(WSAPROTOCOL_INFOW) */
        if (fn_dup(orig, fn_pid(), pi) == 0) {
            SOCKET_mfx ds = ws.WSASocketW(-1 /* FROM_PROTOCOL_INFO */, -1, -1, pi, 0, 1 /* WSA_FLAG_OVERLAPPED */);
            if (ds != INVALID_SOCKET_) { wrapped = ds; owns = true; }
        }
    }
    auto *sbs = new (std::nothrow) SocketByteStream(wrapped, owns);
    if (!sbs) { if (owns) ws.closesocket(wrapped); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IMFByteStream_ *>(sbs)))) { sbs->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== exports */

TT_EXPORTS("mfplat", mfplat_ext,
    /* Win11 / Server 2025 completion (61) */
    TT_X(MFCallStackTracingClearSnapshot), TT_X(MFCallStackTracingLogSessionErrors),
    TT_X(MFCallStackTracingRestoreSnapshot), TT_X(MFCallStackTracingTakeSnapshot),
    TT_X(MFCanEnableHWDRMByDefault), TT_X(MFCheckEnabledViaAppService), TT_X(MFCombineSamples), TT_X(MFCreate2DMediaBufferOn1DMediaBuffer), TT_X(MFCreateAlignedSharedMemoryBuffer),
    TT_X(MFCreateByteStreamHandlerAppServiceActivate), TT_X(MFCreateByteStreamHandlerInprocActivate),
    TT_X(MFCreateContentDecryptorContext), TT_X(MFCreateContentProtectionDevice),
    TT_X(MFCreateDXGICrossAdapterBuffer), TT_X(MFCreateEMEStoreObject), TT_X(MFCreateFileFromHandle),
    TT_X(MFCreateMFByteStreamOnIStreamWithFlags), TT_X(MFCreateMediaEventResult),
    TT_X(MFCreateMediaExtensionActivate), TT_X(MFCreateMediaExtensionActivateNoInit),
    TT_X(MFCreateMediaExtensionAppServiceActivate), TT_X(MFCreateMediaExtensionInprocActivate),
    TT_X(MFCreateMediaTypeFromProperties), TT_X(MFCreateMemoryBufferFromRawBuffer),
    TT_X(MFCreateMuxStreamAttributes), TT_X(MFCreateMuxStreamMediaType), TT_X(MFCreateMuxStreamSample),
    TT_X(MFCreateOOPMFTProxy), TT_X(MFCreateOOPMFTRemote), TT_X(MFCreatePropertiesFromMediaType),
    TT_X(MFCreateReusableByteStream), TT_X(MFCreateReusableByteStreamWithSharedLock),
    TT_X(MFCreateSecureBufferAllocator), TT_X(MFCreateSharedMemoryMediaBufferFromMediaType),
    TT_X(MFCreateSourceResolverInternal), TT_X(MFCreateStagingSurfaceWrapper),
    TT_X(MFCreateTelemetrySession), TT_X(MFCreateVideoDecryptorContext),
    TT_X(MFCreateWICBitmapBuffer), TT_X(MFCreateWICDecoderProxy),
    TT_X(MFEnumLocalMFTRegistrations), TT_X(MFGetCallStackTracingWeakReference),
    TT_X(MFGetContentProtectionSystemCLSID), TT_X(MFGetDXGIDeviceManageMode), TT_X(MFGetPlatformFlags),
    TT_X(MFGetSupportedMimeTypes), TT_X(MFGetSupportedSchemes),
    TT_X(MFInvalidateMFTEnumCache), TT_X(MFIsBottomUpFormat), TT_X(MFIsContentProtectionDeviceSupported),
    TT_X(MFSetMinimumMemoryAlignment), TT_X(MFSetWindowForContentProtection),
    TT_X(MFSplitSample), TT_X(MFWrapSocket),
    TT_X(MFSerializePresentationDescriptor), TT_X(MFDeserializePresentationDescriptor),
    TT_X(MFSerializeMediaTypeToStream), TT_X(MFDeserializeMediaTypeFromStream), TT_X(MFSerializeEvent), TT_X(MFDeserializeEvent),
    TT_X(PropVariantToStream), TT_X(PropVariantFromStream), TT_X(CopyPropVariant), TT_X(CreatePropVariant), TT_X(DestroyPropVariant),
    TT_X(FormatTagFromWfx), TT_X(ValidateWaveFormat), TT_X(GetAMSubtypeFromD3DFormat), TT_X(GetD3DFormatFromMFSubtype),
    TT_X(MFGetMFTMerit), TT_X(MFAppendCollection), TT_X(MFCreateGuid), TT_X(MFCreateMemoryStream), TT_X(MFCreateURLFromPath),
    TT_X(MFGetPlatform), TT_X(MFGetPlatformVersion), TT_X(MFPlatformBigEndian), TT_X(MFPlatformLittleEndian),
    TT_X(MFGetRandomNumber), TT_X(MFGetConfigurationDWORD), TT_X(MFGetConfigurationString), TT_X(MFGetConfigurationPolicy),
    TT_X(MFGetConfigurationStore), TT_X(MFIsFeatureEnabled), TT_X(MFIsQueueThread), TT_X(MFBlockThread), TT_X(MFUnblockThread),
    TT_X(MFGetIoPortHandle), TT_X(MFJoinIoPort), TT_X(MFCreateSystemUnderlyingClock), TT_X(MFStreamDescriptorProtectMediaType),
    TT_X(MFGetPrivateWorkqueues), TT_X(MFRecordError), TT_X(MFTraceError), TT_X(MFTraceFuncEnter),
    TT_X(MFGetAdaptersAddresses), TT_X(MFFreeAdaptersAddresses), TT_X(MFCompareSockaddrAddresses), TT_X(MFSetSockaddrAny),
    TT_X(MFGetNumericNameFromSockaddr), TT_X(MFGetSockaddrFromNumericName), TT_X(MFBeginGetHostByName), TT_X(MFEndGetHostByName),
    TT_X(MFCreateSocket), TT_X(MFCreateSocketListener), TT_X(MFCreateUdpSockets))
static WINAPI HRESULT tt_mf_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    return tt::com_clear(factory) ? (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */ : E_POINTER;
}
static WINAPI HRESULT tt_MFCreateEncryptedMediaExtensionsStoreActivate(void *app, void *ctx, const WCHAR *id, void **out)
{
    (void)app; (void)ctx; (void)id;
    return tt::com_clear(out) ? E_NOTIMPL : E_POINTER;
}
static WINAPI HRESULT tt_MFCreateMuxSink(GUID guidOutputSubType, void *pOutputAttributes, void *pOutputByteStream, void **ppMuxSink)
{
    if (!ppMuxSink || !tt_mem_writable(ppMuxSink, sizeof(void *))) return E_POINTER;
    /* Win11 (RUN18 part J, p19_sweep220): refusals leave *ppMuxSink untouched; non-writable (memory)
     * stream -> E_INVALIDARG; missing types (incl. NULL stream) -> MF_E_INVALIDMEDIATYPE for all containers. */
    IMFByteStream_ *bs = nullptr;
    if (pOutputByteStream) {
        bs = static_cast<IMFByteStream_ *>(pOutputByteStream);
        if (!tt_probe_com_iface(bs, 18, true)) return E_INVALIDARG;
        DWORD bscaps = 0;
        HRESULT chr;
        { tt::AppCall app; chr = bs->GetCapabilities(&bscaps); }
        if (chr < 0 || !(bscaps & 2u /* MFBYTESTREAM_IS_WRITABLE */)) return E_INVALIDARG;
    }
    tt::CallRefs refs;
    auto hold_c = [&](void *q) { if (q) refs.hold(q, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); }); };
    TranscodeTargets t;
    t.container = guidOutputSubType;
    if (pOutputAttributes) {
        auto *unk = static_cast<tt::IUnknown *>(pOutputAttributes);
        if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        IMFMediaType_ *mt = nullptr;
        HRESULT qhr = with_sg(IID_IMFMediaType, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&mt); });
        if (qhr >= 0 && mt) {
            hold_c(mt);
            if (tt_probe_com_iface(mt, 34, true)) {
                GUID major = {};
                HRESULT mhr;
                { tt::AppCall app; mhr = mt->GetMajorType(&major); }
                if (mhr >= 0 && (guid_eq(major, MFMediaType_Video) || guid_eq(major, MFMediaType_Audio))) {
                    IMFMediaType_ *copy = nullptr;
                    if (tt_mf_create_media_type(&copy) >= 0 && copy) {
                        hold_c(copy);
                        { tt::AppCall app; mt->CopyAllItems(copy); }
                        if (guid_eq(major, MFMediaType_Video)) t.video = copy;
                        else t.audio = copy;
                    }
                }
            }
            refs.undo(mt);
        }
    }
    if (!t.video && !t.audio) { t.video = nullptr; t.audio = nullptr; return MF_E_INVALIDMEDIATYPE; }
    if (!bs) { t.video = nullptr; t.audio = nullptr; return E_INVALIDARG; }
    IMFMediaSink_ *sink = nullptr;
    HRESULT hr = create_container_sink(t, bs, &sink);
    t.video = nullptr;
    t.audio = nullptr;
    if (hr < 0) return hr;
    if (!tt_poke(ppMuxSink, static_cast<void *>(sink))) { sink->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateProtectedEnvironmentAccess(void **ppAccess)
{
    return tt::com_clear(ppAccess) ? E_NOTIMPL : E_POINTER;
}
static WINAPI HRESULT tt_MFCreateSoundEventSchemePlugin(const GUID *pguid, void **ppPlugin)
{
    if (!tt::com_clear(ppPlugin)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(pguid, &g)) return E_INVALIDARG;
    auto *sh = new (std::nothrow) SoundEventSchemeHandler;
    if (!sh) return E_OUTOFMEMORY;
    HRESULT hr = sh->QueryInterface(g, ppPlugin);
    sh->Release();
    return hr;
}
static WINAPI HRESULT tt_MFCreateTranscodeTopologyFromByteStream(void *pSrc, void *pOutputStream, void *pProfile, void **ppTranscodeTopo)
{
    if (!tt::com_clear(ppTranscodeTopo)) return E_POINTER;
    if (!pSrc || !pOutputStream || !pProfile) return E_INVALIDARG;
    auto *src = static_cast<IMFMediaSource_ *>(pSrc);
    auto *bs = static_cast<IMFByteStream_ *>(pOutputStream);
    auto *prof = static_cast<IMFTranscodeProfile_ *>(pProfile);
    if (!tt_probe_com_iface(src, 10, true) || !tt_probe_com_iface(bs, 18, true) || !tt_probe_com_iface(prof, 9, true))
        return E_INVALIDARG;
    tt::CallRefs refs;
    { tt::AppCall app; bs->AddRef(); }
    auto *ref = new (std::nothrow) GuestObjRef<IMFByteStream_>(bs);
    if (!ref) { tt::AppCall app; bs->Release(); return E_OUTOFMEMORY; }
    auto *bsa = new (std::nothrow) ByteStreamActivate(ref);
    if (!bsa) { ref->drop(); return E_OUTOFMEMORY; }
    auto *act = new (std::nothrow) TranscodeSinkActivate;
    if (!act) { bsa->Release(); return E_OUTOFMEMORY; }
    refs.hold(act, [](void *q) { static_cast<TranscodeSinkActivate *>(q)->Release(); });
    HRESULT hr = act->set_stream(bsa);
    bsa->Release();
    if (hr >= 0) hr = build_transcode_topology(src, act, prof, reinterpret_cast<IMFTopology_ **>(ppTranscodeTopo));
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_MFGetLocalId(const BYTE *pbVerifier, DWORD cbVerifier, WCHAR **ppwszId)
{
    if (!tt::com_clear(ppwszId)) return E_POINTER;
    if (cbVerifier && (!pbVerifier || !tt_mem_readable(pbVerifier, cbVerifier))) return E_INVALIDARG;
    uint64_t h1 = tt_fnv1a_64("Titania-LocalId-1", 17);
    uint64_t h2 = tt_fnv1a_64("Titania-LocalId-2", 17);
    for (DWORD off = 0; off < cbVerifier; ) {
        BYTE tmp[512];
        DWORD step = cbVerifier - off;
        if (step > sizeof tmp) step = (DWORD)sizeof tmp;
        if (!tt_peek_copy(tmp, pbVerifier + off, step)) return E_INVALIDARG;
        h1 = tt_fnv1a_64_update(h1, tmp, step);
        h2 = tt_fnv1a_64_update(h2, tmp, step);
        off += step;
    }
    WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(33 * sizeof(WCHAR));
    if (!out) return E_OUTOFMEMORY;
    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < 16; i++) out[i] = (WCHAR)hex[(h1 >> (60 - i * 4)) & 0xFu];
    for (int i = 0; i < 16; i++) out[16 + i] = (WCHAR)hex[(h2 >> (60 - i * 4)) & 0xFu];
    out[32] = 0;
    if (!mfx_poke_ptr(ppwszId, out)) {
        tt_CoTaskMemFree(out);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_MFGetSystemId(void **ppSystemId)
{
    if (!ppSystemId || !tt_mem_writable(ppSystemId, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) SystemIdObj;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppSystemId, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFLoadSignedLibrary(const WCHAR *pszName, void **ppLib)
{
    if (!ppLib || !tt_mem_writable(ppLib, sizeof(void *)) || !tt_poke(ppLib, (void *)nullptr)) return E_POINTER;
    if (!pszName) return E_POINTER;
    std::u16string nm;
    if (!tt_read_guest_wstr(pszName, nm) || nm.empty()) return E_INVALIDARG;
    auto ll = (HMODULE (WINAPI *)(const WCHAR *))tt_mfx_fn("kernel32", "LoadLibraryW");
    if (!ll) return E_FAIL;
    HMODULE m = ll((const WCHAR *)nm.c_str());
    if (!m) {
        auto gle = (DWORD (WINAPI *)())tt_mfx_fn("kernel32", "GetLastError");
        DWORD err = gle ? gle() : 126u; /* ERROR_MOD_NOT_FOUND */
        return hresult_from_win32(err ? err : 126u);
    }
    auto *obj = new (std::nothrow) SignedLibraryObj(m);
    if (!obj) {
        auto fl = (BOOL (WINAPI *)(HMODULE))tt_mfx_fn("kernel32", "FreeLibrary");
        if (fl) fl(m);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(ppLib, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFRR_CreateActivate(const WCHAR *pszUrl, void **ppActivate)
{
    if (!ppActivate || !tt_mem_writable(ppActivate, sizeof(void *)) || !tt_poke(ppActivate, (void *)nullptr)) return E_POINTER;
    if (!pszUrl) return E_POINTER;
    std::u16string url;
    if (!tt_read_guest_wstr(pszUrl, url) || url.empty()) return E_INVALIDARG;
    auto *obj = new (std::nothrow) UrlSourceActivate(std::move(url));
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppActivate, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

TT_EXPORTS("mf", mf_ext,
    { "DllGetActivationFactory", (void *)tt_mf_DllGetActivationFactory },
    TT_X(MFCreateEncryptedMediaExtensionsStoreActivate), TT_X(MFCreateMuxSink),
    TT_X(MFCreateProtectedEnvironmentAccess), TT_X(MFCreateSoundEventSchemePlugin),
    TT_X(MFCreateTranscodeTopologyFromByteStream), TT_X(MFGetLocalId),
    TT_X(MFGetSystemId), TT_X(MFLoadSignedLibrary), TT_X(MFRR_CreateActivate),
    TT_X(MFCreateTranscodeProfile), TT_X(MFCreateTranscodeSinkActivate), TT_X(MFCreateTranscodeTopology),
    TT_X(MFCreateWMAEncoderActivate), TT_X(MFCreateWMVEncoderActivate), TT_X(MFCreateDeviceSourceActivate),
    TT_X(MFCreateAggregateSource), TT_X(MFCreateCredentialCache), TT_X(MFCreateProxyLocator),
    TT_X(MFCreatePMPMediaSession), TT_X(MFCreatePMPServer), TT_X(MFCreatePMPHost),
    TT_X(AppendPropVariant), TT_X(ConvertPropVariant), TT_X(CopyPropertyStore), TT_X(ExtractPropVariant), TT_X(MergePropertyStore),
    TT_X(MFReadSequencerSegmentOffset))

namespace tt_mfattr {

void unkbox_drop(void *p) { tt::ComBoxPin<tt::IUnknown>::drop(p); }
void unk_drop(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
void unkbox_free_only(void *p) { if (p && !tt_unwind_ending) delete static_cast<UnkBox *>(p); }

Value::Value(const Value &o) : vt(o.vt), bytes(o.bytes)
{
    memcpy(&g, &o.g, sizeof g);
    if (vt == T_UNKNOWN && unk_box) unk_box->pin();
}

Value &Value::operator=(const Value &o)
{
    if (this != &o) {
        clear();
        vt = o.vt; bytes = o.bytes; memcpy(&g, &o.g, sizeof g);
        if (vt == T_UNKNOWN && unk_box) unk_box->pin();
    }
    return *this;
}

Value &Value::operator=(Value &&o) noexcept
{
    if (this != &o) {
        clear();
        vt = o.vt; bytes = std::move(o.bytes); memcpy(&g, &o.g, sizeof g);
        o.vt = 0; o.u64 = 0;
    }
    return *this;
}

Value::~Value() { clear(); }

void Value::clear()
{
    UnkBox *b = (vt == T_UNKNOWN) ? unk_box : nullptr;
    vt = 0; u64 = 0; bytes.clear();
    if (b && !tt_unwind_ending) b->unpin();
}

bool Value::operator==(const Value &o) const
{
    if (vt != o.vt) return false;
    switch (vt) {
    case T_UINT32: return u32 == o.u32;
    case T_UINT64: return u64 == o.u64;
    case T_DOUBLE: return d == o.d;
    case T_GUID: return guid_eq(g, o.g);
    case T_UNKNOWN: return unk_ptr() == o.unk_ptr();
    default: return bytes == o.bytes;
    }
}

bool copy_value(const Value &src, Value *dst)
{
    dst->clear();
    if (!src.bytes.empty()) {
        if (!tt::try_vec_grow(dst->bytes, src.bytes.size())) return false;
        dst->bytes.assign(src.bytes.begin(), src.bytes.end());
    }
    dst->vt = src.vt;
    memcpy(&dst->g, &src.g, sizeof(dst->g));
    if (dst->vt == T_UNKNOWN && dst->unk_box) dst->unk_box->pin();
    return true;
}

static inline __attribute__((always_inline)) Value *find_item(AttrVec *items, const GUID &k)
{
    for (auto &i : *items) if (guid_eq(i.first, k)) return &i.second;
    return nullptr;
}

static WINAPI __attribute__((noinline, cold, noipa)) HRESULT set_scalar_slow_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *key, DWORD vt, const void *src, size_t n)
{
    Value v;
    v.vt = vt;
    if (n == 4) { UINT x; memcpy(&x, src, 4); v.u32 = x; }
    else if (n == 8) { ULONGLONG x; memcpy(&x, src, 8); v.u64 = x; }
    else { GUID x; memcpy(&x, src, 16); v.g = x; }
    Value dropped;
    {
        tt::CallLock l(lock);
        if (Value *e = find_item(items, *key)) {
            dropped = std::move(*e);
            *e = std::move(v);
        } else {
            if (!tt::try_vec_grow(*items, items->size() + 1)) return E_OUTOFMEMORY;
            items->push_back({ *key, std::move(v) });
        }
    }
    return S_OK;
}

WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT set_scalar_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, const void *src, size_t n)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (__builtin_expect(v && v->vt == vt, 1)) {
            if (n == 4) { UINT x; memcpy(&x, src, 4); v->u32 = x; }
            else if (n == 8) { ULONGLONG x; memcpy(&x, src, 8); v->u64 = x; }
            else { GUID x; memcpy(&x, src, 16); v->g = x; }
            return S_OK;
        }
    }
    return set_scalar_slow_ms(lock, items, &key, vt, src, n);
}

WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_len_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, UINT *out, bool is_str)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    UINT sz = 0;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        size_t nb = v->bytes.size();
        sz = is_str ? (nb >= 2 ? (UINT)(nb / 2 - 1) : 0u) : (UINT)nb;
    }
    if (out && !tt_probe_poke_copy(out, &sz, sizeof(sz))) return E_POINTER;
    return S_OK;
}

static WINAPI __attribute__((noinline, cold, noipa)) HRESULT get_bytes_large_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *key, DWORD vt,
    void *buf, UINT size, UINT *out_len, bool is_str)
{
    uint8_t *heap_buf = nullptr;
    tt::UnwindUndo heap_undo((void *)nullptr, [](void *p) { if (p && !tt_unwind_ending) delete[] static_cast<uint8_t *>(p); });
    size_t nb = 0;
    UINT out_val = 0;
    bool too_small = false;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, *key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        nb = v->bytes.size();
        size_t need = is_str ? (nb / 2) : nb;
        out_val = is_str ? (need ? (UINT)(need - 1) : 0u) : (UINT)nb;
        if (!buf || size < need) {
            too_small = true;
        } else if (nb > 0) {
            heap_buf = new (std::nothrow) uint8_t[nb];
            if (!heap_buf) return E_OUTOFMEMORY;
            heap_undo.held(heap_buf);
            memcpy(heap_buf, v->bytes.data(), nb);
        }
    }
    HRESULT hr = S_OK;
    if (out_len && !tt_probe_poke_copy(out_len, &out_val, sizeof(out_val))) hr = E_POINTER;
    else if (too_small) hr = E_NOT_SUFFICIENT_BUFFER;
    else if (nb > 0 && !tt_probe_poke_copy(buf, heap_buf, nb)) hr = E_POINTER;
    if (heap_buf) {
        tt::NoStop ns;
        heap_undo.end();
        delete[] heap_buf;
    }
    return hr;
}

WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_bytes_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt,
    void *buf, UINT size, UINT *out_len, bool is_str)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    alignas(16) uint8_t small[512];
    size_t nb = 0;
    UINT out_val = 0;
    bool too_small = false;
    bool need_large = false;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        nb = v->bytes.size();
        size_t need = is_str ? (nb / 2) : nb;
        out_val = is_str ? (need ? (UINT)(need - 1) : 0u) : (UINT)nb;
        if (!buf || size < need) {
            too_small = true;
        } else if (nb > sizeof(small)) {
            need_large = true;
        } else if (nb > 0) {
            tt_block_move(small, v->bytes.data(), nb);
        }
    }
    if (__builtin_expect(need_large, 0))
        return get_bytes_large_ms(lock, items, &key, vt, buf, size, out_len, is_str);
    if (out_len && !tt_probe_poke_copy(out_len, &out_val, sizeof(out_val))) return E_POINTER;
    if (too_small) return E_NOT_SUFFICIENT_BUFFER;
    if (nb > 0 && !tt_probe_poke_copy(buf, small, nb)) return E_POINTER;
    return S_OK;
}

bool from_prop(const PROPVARIANT &p, Value *v, HRESULT *err)
{
    v->clear();
    if (err) *err = MF_E_INVALIDTYPE;
    const void *pp = &p;
    __asm__("" : "+r"(pp));
    PROPVARIANT pv = {};
    if (!pp || !tt_mem_readable(pp, sizeof(pv)) || !tt_probe_peek_copy(&pv, pp, sizeof(pv))) {
        if (err) *err = E_POINTER;
        return false;
    }
    switch (pv.vt) {
    case VT_UI4: v->vt = T_UINT32; v->u32 = pv.ulVal; return true;
    case VT_UI8: v->vt = T_UINT64; v->u64 = pv.uhVal; return true;
    case VT_R8: v->vt = T_DOUBLE; v->d = pv.dblVal; return true;
    case VT_CLSID:
        if (!pv.puuid) return false;
        if (!tt_mem_readable(pv.puuid, sizeof(GUID)) || !tt_probe_peek_copy(&v->g, pv.puuid, sizeof(GUID))) {
            if (err) *err = E_POINTER;
            return false;
        }
        v->vt = T_GUID;
        return true;
    case VT_LPWSTR: {
        if (!pv.pwszVal) return false;
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(pv.pwszVal, ws, false, &oom)) {
            if (err) *err = oom ? E_OUTOFMEMORY : E_POINTER;
            return false;
        }
        size_t n1 = 0, bytes = 0;
        if (!tt::checked_add(ws.size(), (size_t)1, &n1) || !tt::checked_mul(n1, sizeof(WCHAR), &bytes) ||
            !tt::try_vec_grow(v->bytes, bytes)) {
            if (err) *err = E_OUTOFMEMORY;
            return false;
        }
        v->bytes.resize(bytes);
        if (!ws.empty()) memcpy(v->bytes.data(), ws.data(), ws.size() * sizeof(WCHAR));
        v->bytes[bytes - 2] = 0;
        v->bytes[bytes - 1] = 0;
        v->vt = T_STRING;
        return true;
    }
    case VT_VECTOR | VT_UI1: {
        if (pv.blob.cbSize) {
            if (!pv.blob.pBlobData || !tt_mem_readable(pv.blob.pBlobData, pv.blob.cbSize)) {
                if (err) *err = E_POINTER;
                return false;
            }
            if (!tt::try_vec_grow(v->bytes, pv.blob.cbSize)) {
                if (err) *err = E_OUTOFMEMORY;
                return false;
            }
            v->bytes.resize(pv.blob.cbSize);
            if (!tt_probe_peek_copy(v->bytes.data(), pv.blob.pBlobData, pv.blob.cbSize)) {
                v->bytes.clear();
                if (err) *err = E_POINTER;
                return false;
            }
        }
        v->vt = T_BLOB;
        return true;
    }
    case VT_UNKNOWN: {
        tt::IUnknown *u = (tt::IUnknown *)pv.punkVal;
        if (u) {
            if (!tt_probe_com_iface(u, 3, true)) {
                if (err) *err = E_INVALIDARG;
                return false;
            }
            auto *b = new (std::nothrow) UnkBox(u);
            if (!b) {
                if (err) *err = E_OUTOFMEMORY;
                return false;
            }
            tt::UnwindUndo b_undo(b, unkbox_free_only);
            { tt::AppCall app; u->AddRef(); }
            b_undo.end();
            v->vt = T_UNKNOWN; v->unk_box = b;
        } else {
            v->vt = T_UNKNOWN; v->unk_box = nullptr;
        }
        return true;
    }
    }
    return false;
}

HRESULT to_prop_unk(tt::IUnknown *u, PROPVARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    PROPVARIANT empty = {};
    if (!tt_probe_poke_copy(p, &empty, sizeof(empty))) return E_POINTER;
    PROPVARIANT local = {};
    local.vt = (USHORT)T_UNKNOWN;
    local.punkVal = u;
    if (u && !tt::com_addref_safe(u)) return E_NOINTERFACE;
    if (!tt_probe_poke_copy(p, &local, sizeof(local))) {
        tt::com_release_safe(u);
        return E_POINTER;
    }
    return S_OK;
}

HRESULT to_prop(const Value &v, PROPVARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    if (v.vt == T_UNKNOWN) return to_prop_unk(v.unk_ptr(), p);
    PROPVARIANT empty = {};
    if (!tt_probe_poke_copy(p, &empty, sizeof(empty))) return E_POINTER;
    PROPVARIANT local = {};
    void *alloc = nullptr;
    switch (v.vt) {
    case T_UINT32: local.ulVal = v.u32; break;
    case T_UINT64: local.uhVal = v.u64; break;
    case T_DOUBLE: local.dblVal = v.d; break;
    case T_GUID:
        if (!(alloc = co_alloc(sizeof(GUID)))) return E_OUTOFMEMORY;
        memcpy(alloc, &v.g, sizeof(GUID));
        local.puuid = (GUID *)alloc;
        break;
    case T_STRING:
        if (!(alloc = co_alloc(v.bytes.size() ? v.bytes.size() : sizeof(WCHAR)))) return E_OUTOFMEMORY;
        if (!v.bytes.empty()) memcpy(alloc, v.bytes.data(), v.bytes.size());
        else memset(alloc, 0, sizeof(WCHAR));
        local.pwszVal = (WCHAR *)alloc;
        break;
    case T_BLOB:
        if (!(alloc = co_alloc(v.bytes.size() ? v.bytes.size() : 1))) return E_OUTOFMEMORY;
        if (!v.bytes.empty()) memcpy(alloc, v.bytes.data(), v.bytes.size());
        local.blob.pBlobData = (BYTE *)alloc;
        local.blob.cbSize = (ULONG)v.bytes.size();
        break;
    }
    local.vt = (USHORT)v.vt;
    if (!tt_probe_poke_copy(p, &local, sizeof(local))) {
        co_free(alloc);
        return E_POINTER;
    }
    return S_OK;
}

void attr_drain(AttrVec *items)
{
    while (!items->empty()) {
        Value v = std::move(items->back().second);
        items->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        v.clear();
    }
}

HRESULT attr_get(tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, Value *out)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    CallLock l(lock);
    Value *v = find_item(items, key);
    if (!v) return MF_E_ATTRIBUTENOTFOUND;
    if (v->vt != vt) return MF_E_INVALIDTYPE;
    if (!copy_value(*v, out)) return E_OUTOFMEMORY;
    return S_OK;
}

HRESULT attr_set_key(tt::CallMutex *lock, AttrVec *items, const GUID &key, Value &&v)
{
    Value dropped;
    {
        CallLock l(lock);
        if (Value *e = find_item(items, key)) {
            dropped = std::move(*e);
            *e = std::move(v);
        } else {
            if (!tt::try_vec_grow(*items, items->size() + 1)) return E_OUTOFMEMORY;
            items->push_back({ key, std::move(v) });
        }
    }
    return S_OK;
}

WINAPI HRESULT attr_get_item(tt::CallMutex *lock, AttrVec *items, const GUID *pk, PROPVARIANT *value)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    Value copy;
    {
        CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (!value) return S_OK;
        if (!copy_value(*v, &copy)) return E_OUTOFMEMORY;
    }
    if (copy.vt == T_UNKNOWN) {
        tt::ComBoxPin<tt::IUnknown> pin(copy.unk_box);
        copy.unk_box = nullptr;
        copy.vt = 0;
        return to_prop_unk(pin.get(), value);
    }
    return to_prop(copy, value);
}

WINAPI HRESULT attr_compare_item(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk,
                                 const PROPVARIANT &value, BOOL *result)
{
    if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    tt::SelfPin<IMFAttributes_> pin_self(self);
    Value want;
    HRESULT ferr = MF_E_INVALIDTYPE;
    if (!from_prop(value, &want, &ferr)) {
        if (ferr == E_POINTER || ferr == E_OUTOFMEMORY) return ferr;
        BOOL f = FALSE;
        return tt_probe_poke_copy(result, &f, sizeof(f)) ? S_OK : E_POINTER;
    }
    BOOL eq = FALSE;
    {
        CallLock l(lock);
        Value *v = find_item(items, key);
        eq = (v && *v == want) ? TRUE : FALSE;
    }
    return tt_probe_poke_copy(result, &eq, sizeof(eq)) ? S_OK : E_POINTER;
}

WINAPI HRESULT attr_compare(IMFAttributes_ *me, IMFAttributes_ *theirs, int match, BOOL *result)
{
    if (!theirs || !result) return E_POINTER;
    if (match < 0 || match > 4) return E_INVALIDARG;
    UINT mine_n = 0, their_n = 0;
    me->GetCount(&mine_n);
    theirs->GetCount(&their_n);
    auto contains = [](IMFAttributes_ *a, IMFAttributes_ *b) {   /* every item of a is in b, equal */
        UINT n = 0; a->GetCount(&n);
        for (UINT i = 0; i < n; i++) {
            GUID k; PROPVARIANT pv; BOOL eq = FALSE;
            if (a->GetItemByIndex(i, &k, &pv) < 0) return false;
            b->CompareItem(k, pv, &eq);
            tt_PropVariantClear(&pv);
            if (!eq) return false;
        }
        return true;
    };
    switch (match) {
    case 0: *result = contains(me, theirs); break;                            /* MF_ATTRIBUTES_MATCH_OUR_ITEMS */
    case 1: *result = contains(theirs, me); break;                            /* THEIR_ITEMS */
    case 2: *result = mine_n == their_n && contains(me, theirs); break;       /* ALL_ITEMS */
    case 3: {                                                                  /* INTERSECTION */
        bool ok = true;
        UINT n = mine_n;
        for (UINT i = 0; i < n && ok; i++) {
            GUID k; PROPVARIANT pv; DWORD t;
            if (me->GetItemByIndex(i, &k, &pv) < 0) break;
            if (theirs->GetItemType(k, &t) >= 0) { BOOL eq = FALSE; theirs->CompareItem(k, pv, &eq); ok = eq; }
            tt_PropVariantClear(&pv);
        }
        *result = ok;
        break;
    }
    case 4: *result = mine_n <= their_n ? contains(me, theirs) : contains(theirs, me); break;   /* SMALLER */
    }
    return S_OK;
}

WINAPI HRESULT attr_get_alloc_string(tt::CallMutex *lock, AttrVec *items, const GUID *pk, WCHAR **out, UINT *len)
{
    if (!out || !len || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    WCHAR *z = nullptr;
    if (!tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
    Value v;
    HRESULT hr = attr_get(lock, items, pk, T_STRING, &v);
    if (hr < 0) return hr;
    size_t bytes = v.bytes.size() ? v.bytes.size() : sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)co_alloc(bytes);
    if (!buf) {
        UINT zero = 0;
        (void)tt_probe_poke_copy(len, &zero, sizeof(zero));
        return E_OUTOFMEMORY;
    }
    if (!v.bytes.empty()) memcpy(buf, v.bytes.data(), v.bytes.size());
    else memset(buf, 0, sizeof(WCHAR));
    UINT cch = v.bytes.size() >= 2 ? (UINT)(v.bytes.size() / 2 - 1) : 0u;
    if (!tt_probe_poke_copy(len, &cch, sizeof(cch)) || !tt_probe_poke_copy(out, &buf, sizeof(buf))) {
        co_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

WINAPI HRESULT attr_get_alloc_blob(tt::CallMutex *lock, AttrVec *items, const GUID *pk, BYTE **out, UINT *size)
{
    if (!out || !size || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
    BYTE *z = nullptr;
    UINT zero = 0;
    if (!tt_probe_poke_copy(out, &z, sizeof(z)) || !tt_probe_poke_copy(size, &zero, sizeof(zero))) return E_POINTER;
    Value v;
    HRESULT hr = attr_get(lock, items, pk, T_BLOB, &v);
    if (hr < 0) return hr;
    BYTE *buf = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1);
    if (!buf) return E_OUTOFMEMORY;
    if (!v.bytes.empty()) memcpy(buf, v.bytes.data(), v.bytes.size());
    UINT sz = (UINT)v.bytes.size();
    if (!tt_probe_poke_copy(size, &sz, sizeof(sz)) || !tt_probe_poke_copy(out, &buf, sizeof(buf))) {
        co_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

WINAPI HRESULT attr_get_unknown(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const GUID *piid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    void *z = nullptr;
    if (!tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    tt::ComBoxPin<tt::IUnknown> pin;
    {
        CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != T_UNKNOWN) return MF_E_INVALIDTYPE;
        if (v->unk_box) {
            v->unk_box->pin();
            pin.set(v->unk_box);
        }
    }
    if (!pin) return E_NOINTERFACE;
    GUID g;
    if (!piid || !tt_probe_read_guid_ms(piid, &g)) return E_POINTER;
    tt::IUnknown *u = pin.get();
    if (!tt_probe_com_iface(u, 3, true)) return E_NOINTERFACE;
    void *res = nullptr;
    HRESULT hr;
    {
        asm volatile("" : "+m"(g));
        tt::AppCall app;
        hr = u->QueryInterface(g, &res);
    }
    tt::UnwindUndo res_undo((hr >= 0 && res) ? res : nullptr, unk_drop);
    pin.reset();
    res_undo.back();
    res_undo.end();
    if (hr >= 0 && !tt_probe_poke_copy(out, &res, sizeof(res))) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(res));
        return E_POINTER;
    }
    return hr;
}

WINAPI HRESULT attr_set_item(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk,
                             const PROPVARIANT &value)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    tt::SelfPin<IMFAttributes_> pin_self(self);
    Value v;
    HRESULT err = MF_E_INVALIDTYPE;
    if (!from_prop(value, &v, &err)) return err;
    return attr_set_key(lock, items, key, std::move(v));
}

WINAPI HRESULT attr_delete_item(tt::CallMutex *lock, AttrVec *items, const GUID *pk)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    Value dropped;
    {
        CallLock l(lock);
        for (size_t i = 0; i < items->size(); i++) {
            if (guid_eq((*items)[i].first, key)) {
                dropped = std::move((*items)[i].second);
                items->erase(items->begin() + (long)i);
                break;
            }
        }
    }
    return S_OK;
}

WINAPI HRESULT attr_delete_all(tt::CallMutex *lock, AttrVec *items)
{
    AttrVec dropped;
    {
        CallLock l(lock);
        dropped.swap(*items);
    }
    return S_OK;
}

WINAPI HRESULT attr_set_string(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const WCHAR *value)
{
    if (!value) return E_INVALIDARG;
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(value, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    size_t n1 = 0, bytes = 0;
    if (!tt::checked_add(ws.size(), (size_t)1, &n1) || !tt::checked_mul(n1, sizeof(WCHAR), &bytes))
        return E_OUTOFMEMORY;
    Value v;
    v.vt = T_STRING;
    if (!tt::try_vec_grow(v.bytes, bytes)) return E_OUTOFMEMORY;
    v.bytes.resize(bytes);
    if (!ws.empty()) memcpy(v.bytes.data(), ws.data(), ws.size() * sizeof(WCHAR));
    v.bytes[bytes - 2] = 0;
    v.bytes[bytes - 1] = 0;
    return attr_set_key(lock, items, key, std::move(v));
}

WINAPI HRESULT attr_set_blob(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const BYTE *buf, UINT size)
{
    if (!buf && size) return E_INVALIDARG;
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    Value v;
    v.vt = T_BLOB;
    if (size) {
        if (!tt_mem_readable(buf, size)) return E_POINTER;
        if (!tt::try_vec_grow(v.bytes, size)) return E_OUTOFMEMORY;
        v.bytes.resize(size);
        if (!tt_probe_peek_copy(v.bytes.data(), buf, size)) return E_POINTER;
    }
    return attr_set_key(lock, items, key, std::move(v));
}

WINAPI HRESULT attr_set_unknown(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk,
                                tt::IUnknown *unk)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    tt::SelfPin<IMFAttributes_> pin_self(self);
    Value v;
    v.vt = T_UNKNOWN;
    if (unk) {
        if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        auto *b = new (std::nothrow) UnkBox(unk);
        if (!b) return E_OUTOFMEMORY;
        tt::UnwindUndo b_undo(b, unkbox_free_only);
        { tt::AppCall app; unk->AddRef(); }
        b_undo.end();
        v.unk_box = b;
    } else {
        v.unk_box = nullptr;
    }
    return attr_set_key(lock, items, key, std::move(v));
}

WINAPI HRESULT attr_get_item_by_index(tt::CallMutex *lock, AttrVec *items, UINT index, GUID *key, PROPVARIANT *value)
{
    GUID k_out = {};
    Value copy;
    {
        CallLock l(lock);
        if (index >= items->size()) return E_INVALIDARG;
        k_out = (*items)[index].first;
        if (value && !copy_value((*items)[index].second, &copy)) return E_OUTOFMEMORY;
    }
    if (key && !tt_probe_poke_copy(key, &k_out, sizeof(k_out))) return E_POINTER;
    if (!value) return S_OK;
    if (copy.vt == T_UNKNOWN) {
        tt::ComBoxPin<tt::IUnknown> pin(copy.unk_box);
        copy.unk_box = nullptr;
        copy.vt = 0;
        return to_prop_unk(pin.get(), value);
    }
    return to_prop(copy, value);
}

WINAPI HRESULT attr_copy_all(IMFAttributes_ *me, tt::CallMutex *lock, AttrVec *items, IMFAttributes_ *dest)
{
    if (!dest) return E_POINTER;
    if (dest == me) return S_OK;
    AttrVec snap;
    {
        CallLock l(lock);
        if (!items->empty()) {
            if (!tt::try_vec_grow(snap, items->size())) return E_OUTOFMEMORY;
            for (const auto &it : *items) {
                Value copy;
                if (!copy_value(it.second, &copy)) return E_OUTOFMEMORY;
                snap.push_back({ it.first, std::move(copy) });
            }
        }
    }
    dest->DeleteAllItems();
    for (auto &i : snap) {
        PROPVARIANT pv;
        if (to_prop(i.second, &pv) < 0) return E_OUTOFMEMORY;
        dest->SetItem(i.first, pv);
        tt_PropVariantClear(&pv);
    }
    return S_OK;
}

} // namespace tt_mfattr
