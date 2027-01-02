/*
 * Windows Imaging Component (windowscodecs.dll): the imaging factory, streams, bitmaps and locks,
 * palettes, format converter, scaler, clipper, flip/rotator, colour contexts and the exports
 * (WICCreateImagingFactory_Proxy, WICConvertBitmapSource, the IWIC*_Proxy wrappers, ...).
 *
 * Codecs live in src/wic_codecs.cpp, metadata in src/wic_meta.cpp, pixel conversion in
 * src/wic_convert.cpp. Wine's windowscodecs needs Wine's Unix side for its codecs, so this is
 * Titania's own: libpng, libjpeg-turbo (dlopen) and Titania's GIF/BMP/ICO/TIFF/DDS code.
 */
#include "wic.h"
#include "util/sysv_lock.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/dib.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/host_io.h"
#include "util/fd_io.h"
#include "util/istream_read.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "com_server.h"
#include <new>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <math.h>
#include <limits.h>
#include <pthread.h>
#include <algorithm>

extern bool tt_vm_ws_materialize(const void *addr, size_t len);
extern bool tt_vm_cow_materialize(void *addr, size_t len);
#include <type_traits>
#include <unordered_set>

#define WIC_NOSP __attribute__((no_stack_protector))

namespace {
static WINAPI __attribute__((noinline, cold)) bool wic_writable_straddle(const void *p, size_t n)
{
    return tt_mem_writable(const_cast<void *>(p), n);
}

static inline __attribute__((always_inline)) bool wic_poke_bytes(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!dst) return false;
    uintptr_t a = (uintptr_t)dst;
    if (__builtin_expect(n > 0x1000u || (a & 0xfffu) > 0x1000u - n, 0) && !wic_writable_straddle(dst, n))
        return false;
    return tt_poke_copy(dst, src, n);
}

template <typename T>
static inline __attribute__((always_inline)) bool wic_poke_val(T *dst, const T &v)
{
    if (!dst) return false;
    if constexpr (std::is_pointer_v<T> || std::is_same_v<T, int> || std::is_same_v<T, UINT> ||
                  std::is_same_v<T, DWORD> || std::is_same_v<T, BOOL> || std::is_same_v<T, ULONG>)
        return tt_poke<false>(dst, v);
    else
        return wic_poke_bytes(dst, &v, sizeof(T));
}

template <typename A, typename B>
static inline __attribute__((always_inline)) bool wic_poke_pair(A *a, const A &va, B *b, const B &vb)
{
    if (!a || !b) return false;
    A old_a{};
    if (!tt_peek_copy(&old_a, a, sizeof(A))) return false;
    if (!wic_poke_val(a, va)) return false;
    if (!wic_poke_val(b, vb)) {
        (void)wic_poke_val(a, old_a);
        return false;
    }
    return true;
}

static inline __attribute__((always_inline)) bool wic_poke_null(void **out)
{
    return out && tt_poke<false>(out, (void *)nullptr);
}

static WINAPI __attribute__((noinline)) bool wic_probe_com_slow(const void *obj, size_t min_slots)
{
    return tt_probe_com_iface(obj, min_slots, true);
}

static inline __attribute__((always_inline)) bool wic_probe_com(const void *obj, size_t min_slots)
{
    return obj && wic_probe_com_slow(obj, min_slots);
}

}

HRESULT wic_copy_string(const WCHAR *s, UINT cch, WCHAR *out, UINT *actual)
{
    /* Win11 26100 parity (H31-GFX-10 / wic_conf_603): writes *actual = len before checking (cch && !out) or out. */
    if (!actual) return E_INVALIDARG;
    UINT len = (UINT)tt_wcslen(s) + 1;
    if (!tt::com_poke_u32_ms(actual, len)) return E_INVALIDARG;
    if (!out) return cch ? E_INVALIDARG : S_OK;
    if (cch < len) return WINCODEC_ERR_INSUFFICIENTBUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) ||
        !tt_poke_copy(out, s, bytes))
        return E_INVALIDARG;
    return S_OK;
}

HRESULT wic_check_rect(const WICRect *rc, UINT w, UINT h, UINT bpp, UINT stride, UINT size, const BYTE *buf, WICRect *out)
{
    WICRect r_in = { 0, 0, (INT)w, (INT)h };
    if (rc && !tt_peek_copy(&r_in, rc, sizeof(r_in))) return E_INVALIDARG;
    if (r_in.X < 0 || r_in.Y < 0 || r_in.Width < 0 || r_in.Height < 0)
        return WIC_E_OVERFLOW;
    if ((uint64_t)r_in.X + r_in.Width > w || (uint64_t)r_in.Y + r_in.Height > h)
        return E_INVALIDARG;
    *out = r_in;
    if (!r_in.Width || !r_in.Height) return S_OK;
    uint64_t rb = ((uint64_t)bpp * (UINT)r_in.Width + 7) / 8;   /* 64-bit: a row can exceed 4 GiB */
    if (stride < rb) return E_INVALIDARG;
    if (!buf) return E_INVALIDARG;
    if ((uint64_t)stride * (r_in.Height - 1) + rb > size) return WINCODEC_ERR_INSUFFICIENTBUFFER;
    return S_OK;
}

HRESULT wic_copy_rect(const BYTE *src, UINT sstride, UINT w, UINT h, UINT bpp, const WICRect *rc, UINT stride, UINT size, BYTE *dst)
{
    WICRect r;
    HRESULT hr = wic_check_rect(rc, w, h, bpp, stride, size, dst, &r);
    if (hr != S_OK || !r.Width || !r.Height) return hr;
    UINT rb = wic_row_bytes(bpp, r.Width);
    uint64_t span = (uint64_t)stride * (uint64_t)(r.Height - 1) + rb;
    if (span > SIZE_MAX || !tt_mem_writable(dst, (size_t)span)) return E_INVALIDARG;
    uint64_t bit0 = (uint64_t)r.X * bpp;
    if (!(bit0 & 7)) {
        const BYTE *s = src + (size_t)r.Y * sstride + bit0 / 8;
        if (stride == sstride && stride == rb) {
            if (!tt_poke_copy(dst, s, (size_t)rb * r.Height)) return E_INVALIDARG;
        } else {
            for (INT y = 0; y < r.Height; y++)
                if (!tt_poke_copy(dst + (size_t)y * stride, s + (size_t)y * sstride, rb)) return E_INVALIDARG;
        }
        return S_OK;
    }
    /* sub-byte formats with an unaligned X: shift bits into a host staging row, then poke to guest */
    BYTE stack_row[4096];
    wic_buf dyn_row;
    BYTE *d = stack_row;
    if (rb > sizeof(stack_row)) {
        if (!dyn_row.alloc(rb)) return E_OUTOFMEMORY;
        d = dyn_row.p;
    }
    unsigned sh = bit0 & 7;
    for (INT y = 0; y < r.Height; y++) {
        const BYTE *s = src + (size_t)(r.Y + y) * sstride + bit0 / 8;
        size_t sbytes = (size_t)sstride > bit0 / 8 ? (size_t)sstride - (size_t)(bit0 / 8) : 0;
        for (UINT i = 0; i < rb; i++) {
            unsigned hi = s[i], lo = i + 1 < sbytes ? s[i + 1] : 0;
            d[i] = (BYTE)((hi << sh) | (lo >> (8 - sh)));
        }
        if (!tt_poke_copy(dst + (size_t)y * stride, d, rb)) return E_INVALIDARG;
    }
    return S_OK;
}

/* ===================================================================== streams */
typedef LONG (WINAPI *shcsof_fn)(const WCHAR *, DWORD, DWORD, BOOL, IStream_ *, IStream_ **);

namespace {
static pthread_mutex_t g_wic_stream_lock = PTHREAD_MUTEX_INITIALIZER;
using WicLiveStreams = std::unordered_set<const void *>;
static WicLiveStreams *g_wic_live_streams = nullptr;
static WINAPI __attribute__((noinline, cold)) WicLiveStreams *wic_live_streams_init()
{
    alignas(WicLiveStreams) static unsigned char storage[sizeof(WicLiveStreams)];
    static auto *s = new (storage) WicLiveStreams();
    __atomic_store_n(&g_wic_live_streams, s, __ATOMIC_RELEASE);
    return s;
}
static WicLiveStreams &wic_live_streams()
{
    WicLiveStreams *s = __atomic_load_n(&g_wic_live_streams, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *wic_live_streams_init();
}

using SelfPin = tt::SelfPin<tt::IUnknown>;

class WicStream final : public tt::Com<WicStream, IWICStream_> {
public:
    enum Kind { NONE, MEM, FILEFD, INNER, REGION } kind = NONE;
    BYTE *mem = nullptr; size_t size = 0, pos = 0;
    int fd = -1; uint64_t fsize = 0, fpos = 0;
    IStream_ *inner = nullptr; uint64_t off = 0, max = 0, rpos = 0;
    BYTE *owned_buf = nullptr;
    LONG own_refs_ = 1;
    bool registered = false;
    WicStream() = default;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    bool register_live()
    {
        tt::SysvScopedLock l(g_wic_stream_lock);
        auto &live = wic_live_streams();
        if (!tt::try_hash_insert_probe(live)) return false;
        live.insert(static_cast<const IWICStream_ *>(this));
        registered = true;
        return true;
    }
    ~WicStream()
    {
        if (registered) {
            tt::SysvScopedLock l(g_wic_stream_lock);
            wic_live_streams().erase(static_cast<const IWICStream_ *>(this));
            registered = false;
        }
        if (fd >= 0) close(fd);
        free(owned_buf);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WicStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->registered) {
            tt::SysvScopedLock l(g_wic_stream_lock);
            wic_live_streams().erase(static_cast<const IWICStream_ *>(self));
            self->registered = false;
        }
        if (IStream_ *in = self->inner) {
            tt::UnwindUndo retry(self, destroy);
            self->inner = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(in);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IWICStream, &IID_IStream_, &IID_ISequentialStream_ });
    }
    HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) override
    {
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        switch (kind) {
        case NONE: return WINCODEC_ERR_NOTINITIALIZED;
        case MEM: {
            if (!buf) return E_INVALIDARG;   /* STG_E_INVALIDPOINTER on Windows */
            if (got && !tt_mem_writable(got, sizeof(*got))) return E_INVALIDARG;
            size_t k = pos < size ? std::min<size_t>(n, size - pos) : 0;
            if (k && !tt_copy_guest(buf, mem + pos, k)) return E_INVALIDARG;
            ULONG u = (ULONG)k;
            if (got && !wic_poke_val(got, u)) return E_INVALIDARG;
            pos += k;
            return S_OK;
        }
        case FILEFD: {
            if (!buf) return E_INVALIDARG;
            if (got && !tt_mem_writable(got, sizeof(*got))) return E_INVALIDARG;
            uint64_t avail = fpos < fsize ? fsize - fpos : 0;
            size_t want = (size_t)std::min<uint64_t>(n, avail);
            if (!want) { ULONG z = 0; if (got && !wic_poke_val(got, z)) return E_INVALIDARG; return S_OK; }
            if (!tt_mem_writable(buf, want)) return E_INVALIDARG;
            tt_vm_ws_materialize(buf, want);
            tt_vm_cow_materialize(buf, want);
            size_t done = 0;
            while (done < want) {
                size_t ask = std::min<size_t>(want - done, 0x40000000u);
                ssize_t r = tt_pread_some(fd, (BYTE *)buf + done, ask, fpos + done);
                if (r < 0) return WIC_HR_WIN32(tt_errno_to_win(errno));
                if (r == 0) break;
                done += (size_t)r;
            }
            fpos += (uint64_t)done;
            ULONG u = (ULONG)done;
            if (got && !wic_poke_val(got, u)) return E_INVALIDARG;
            return S_OK;
        }
        case INNER: { tt::AppCall app; return inner->Read(buf, n, got); }
        case REGION: {
            if (!buf) return E_INVALIDARG;
            if (got && !tt_mem_writable(got, sizeof(*got))) return E_INVALIDARG;
            uint64_t k = rpos < max ? std::min<uint64_t>(n, max - rpos) : 0;
            if (!k) { ULONG z = 0; if (got && !wic_poke_val(got, z)) return E_INVALIDARG; return S_OK; }   /* at the region's end: the inner stream is not read there */
            if (off > (uint64_t)INT64_MAX || rpos > (uint64_t)INT64_MAX - off) return WIC_E_OVERFLOW;
            uint64_t saved = 0;
            bool has_saved = SUCCEEDED(tt_istream_seek(inner, 0, 1, &saved, true));
            HRESULT hr = tt_istream_seek(inner, (int64_t)(off + rpos), 0, nullptr, true);
            if (FAILED(hr)) { if (has_saved) (void)tt_istream_seek(inner, (int64_t)saved, 0, nullptr, true); return hr; }
            size_t g_sz = 0;
            hr = tt_istream_read_exact(inner, buf, (size_t)k, &g_sz, S_FALSE, /*dst_is_guest=*/true, /*check_iunk=*/true, /*allow_partial_loop=*/true);
            if (g_sz > k) g_sz = (size_t)k;
            if (has_saved) (void)tt_istream_seek(inner, (int64_t)saved, 0, nullptr, true);
            if (SUCCEEDED(hr)) {
                ULONG g = (ULONG)g_sz;
                rpos += g;
                if (got && !wic_poke_val(got, g)) return E_INVALIDARG;
            }
            return hr;
        }
        }
        return E_FAIL;
    }
    HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *done) override
    {
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        switch (kind) {
        case NONE: return WINCODEC_ERR_NOTINITIALIZED;
        case FILEFD: return E_ACCESSDENIED_;   /* STG_E_ACCESSDENIED for a read-only file */
        case MEM:
            if (!buf) return E_INVALIDARG;
            if (done && !tt_mem_writable(done, sizeof(*done))) return E_INVALIDARG;
            if ((uint64_t)pos + n > UINT32_MAX) return WIC_E_OVERFLOW;
            if (pos > size || n > size - pos) return STG_E_MEDIUMFULL_;
            if (n && !tt_copy_guest(mem + pos, buf, n)) return E_INVALIDARG;
            if (done && !wic_poke_val(done, n)) return E_INVALIDARG;
            pos += n;
            return S_OK;
        case INNER: { tt::AppCall app; return inner->Write(buf, n, done); }
        case REGION: {
            if (!buf) return E_INVALIDARG;
            if (done && !tt_mem_writable(done, sizeof(*done))) return E_INVALIDARG;
            uint64_t k = rpos < max ? std::min<uint64_t>(n, max - rpos) : 0;
            if (!k) { ULONG z = 0; if (done && !wic_poke_val(done, z)) return E_INVALIDARG; return S_OK; }
            if (off > (uint64_t)INT64_MAX || rpos > (uint64_t)INT64_MAX - off) return WIC_E_OVERFLOW;
            uint64_t saved = 0;
            bool has_saved = SUCCEEDED(tt_istream_seek(inner, 0, 1, &saved, true));
            HRESULT hr = tt_istream_seek(inner, (int64_t)(off + rpos), 0, nullptr, true);
            if (FAILED(hr)) { if (has_saved) (void)tt_istream_seek(inner, (int64_t)saved, 0, nullptr, true); return hr; }
            size_t w_sz = 0;
            hr = tt_istream_write_exact(inner, buf, (size_t)k, &w_sz, WINCODEC_ERR_STREAMWRITE, /*src_is_guest=*/true, /*check_iunk=*/true);
            if (w_sz > k) w_sz = (size_t)k;
            if (has_saved) (void)tt_istream_seek(inner, (int64_t)saved, 0, nullptr, true);
            if (SUCCEEDED(hr)) {
                ULONG w = (ULONG)w_sz;
                rpos += w;
                if (done && !wic_poke_val(done, w)) return E_INVALIDARG;
            }
            return hr;
        }
        }
        return E_FAIL;
    }
    uint64_t region_end() const
    {
        STATSTG_ st = {};
        if (inner && SUCCEEDED(tt_istream_stat(inner, &st, sizeof(st), 1, true))) {
            if (st.pwcsName) tt_CoTaskMemFree(st.pwcsName);
            uint64_t avail = st.cbSize > off ? st.cbSize - off : 0;
            return std::min(max, avail);
        }
        return max;
    }
    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newpos) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        if (kind == INNER) { tt::AppCall app; return inner->Seek(move, origin, newpos); }
        uint64_t cur = kind == REGION ? rpos : (kind == FILEFD ? fpos : (uint64_t)pos);
        uint64_t end = kind == REGION ? region_end() : (kind == FILEFD ? fsize : (uint64_t)size);
        uint64_t base;
        if (origin == 0) base = 0;
        else if (origin == 1) base = cur;
        else if (origin == 2) base = end;
        else return E_INVALIDARG;   /* STG_E_INVALIDFUNCTION */
        HRESULT oob = kind == REGION ? WINCODEC_ERR_VALUEOUTOFRANGE : E_INVALIDARG;
        HRESULT ovf = kind == REGION ? WINCODEC_ERR_VALUEOUTOFRANGE : WIC_E_OVERFLOW;
        uint64_t np;
        if (move >= 0) {
            uint64_t u = (uint64_t)move;
            if (kind == MEM && u > 0xffffffffull) return ovf;
            if (__builtin_add_overflow(base, u, &np) || np > (uint64_t)INT64_MAX) return ovf;
            if (kind == MEM && np > 0xffffffffull) return ovf;
            if (np > end) return oob;
        } else {
            uint64_t mag = -(uint64_t)move;   /* unsigned negation: safe for INT64_MIN */
            if (mag > base) return ovf;
            np = base - mag;
            if (np > end) return oob;
        }
        if (newpos && !wic_poke_bytes(newpos, &np, sizeof(np))) return E_INVALIDARG;
        if (kind == REGION) rpos = np;
        else if (kind == FILEFD) fpos = np;
        else pos = (size_t)np;
        return S_OK;
    }
    HRESULT WINAPI __attribute__((noinline)) set_size_inner(uint64_t n)
    {
        if (!wic_probe_com(inner, 7)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->SetSize(n);
    }
    HRESULT WINAPI __attribute__((noinline)) commit_inner(DWORD f)
    {
        if (!wic_probe_com(inner, 9)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->Commit(f);
    }
    HRESULT WINAPI __attribute__((noinline)) revert_inner()
    {
        if (!wic_probe_com(inner, 10)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->Revert();
    }
    HRESULT WINAPI __attribute__((noinline)) lock_region_inner(uint64_t a, uint64_t b, DWORD t)
    {
        if (!wic_probe_com(inner, 11)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->LockRegion(a, b, t);
    }
    HRESULT WINAPI __attribute__((noinline)) unlock_region_inner(uint64_t a, uint64_t b, DWORD t)
    {
        if (!wic_probe_com(inner, 12)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->UnlockRegion(a, b, t);
    }
    HRESULT WINAPI __attribute__((noinline)) stat_inner(STATSTG_ *st, DWORD flag)
    {
        if (!wic_probe_com(inner, 13)) return E_NOTIMPL;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        tt::AppCall app;
        return inner->Stat(st, flag);
    }
    HRESULT WINAPI WIC_NOSP SetSize(uint64_t n) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        return kind == INNER ? set_size_inner(n) : E_NOTIMPL;
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        return kind == NONE ? WINCODEC_ERR_NOTINITIALIZED : E_NOTIMPL;   /* also over an IStream (Win11 26100, sweep218 stream2.IWICStream.*) */
    }
    HRESULT WINAPI WIC_NOSP Commit(DWORD f) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        return kind == INNER ? commit_inner(f) : S_OK;
    }
    HRESULT WINAPI WIC_NOSP Revert() override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        return kind == INNER ? revert_inner() : E_NOTIMPL;
    }
    HRESULT WINAPI WIC_NOSP LockRegion(uint64_t a, uint64_t b, DWORD t) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        return kind == INNER ? lock_region_inner(a, b, t) : E_NOTIMPL;
    }
    HRESULT WINAPI WIC_NOSP UnlockRegion(uint64_t a, uint64_t b, DWORD t) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        return kind == INNER ? unlock_region_inner(a, b, t) : E_NOTIMPL;
    }
    HRESULT WINAPI WIC_NOSP Stat(STATSTG_ *st, DWORD flag) override
    {
        if (kind == NONE) return WINCODEC_ERR_NOTINITIALIZED;
        if (kind == INNER) return stat_inner(st, flag);
        if (!st) return E_INVALIDARG;
        STATSTG_ tmp = {};
        tmp.type = 2;   /* STGTY_STREAM */
        tmp.cbSize = kind == REGION ? max : (kind == FILEFD ? fsize : (uint64_t)size);
        return wic_poke_bytes(st, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        return kind == NONE ? WINCODEC_ERR_NOTINITIALIZED : E_NOTIMPL;
    }
    HRESULT WINAPI WIC_NOSP InitializeFromIStream(IStream_ *s) override
    {
        if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
        if (kind != NONE) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        { tt::AppCall app; s->AddRef(); }
        inner = s; kind = INNER;
        return S_OK;
    }
    HRESULT WINAPI InitializeFromFilename(const WCHAR *name, DWORD access) override
    {
        std::u16string wname;
        bool oom = false;
        if (!name || !tt_peek_guest_wstr(name, wname, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        const WCHAR *safe_name = (const WCHAR *)wname.c_str();
        if (kind != NONE) return WINCODEC_ERR_WRONGSTATE;
        if (access & 0x40000000 /* GENERIC_WRITE */) {
            static void *sh_slot_; shcsof_fn const sh = (shcsof_fn)tt_cached_builtin(&sh_slot_, "shlwapi", "SHCreateStreamOnFileEx");
            IStream_ *s = nullptr;
            /* STGM_CREATE | STGM_WRITE | STGM_SHARE_DENY_WRITE (as Windows' own file streams) */
            DWORD mode = 0x1000 | ((access & 0x80000000) ? 2 : 1) | 0x20;
            HRESULT hr = sh ? sh(safe_name, mode, 0x80, TRUE, nullptr, &s) : E_NOTIMPL;
            if (FAILED(hr)) return hr;
            inner = s; kind = INNER;
            return S_OK;
        }
        char *u8 = tt_w2u(safe_name, -1);
        if (!u8) return E_OUTOFMEMORY;
        char *path = tt_win_to_unix(u8);
        free(u8);
        if (!path) return WIC_HR_WIN32(3);
        struct stat st = {};
        int fd = tt_open_regular_ro(path, &st);
        int e = errno;
        if (fd < 0 && e == ENOENT) {   /* a missing directory is ERROR_PATH_NOT_FOUND, a missing file ERROR_FILE_NOT_FOUND */
            char *sl = strrchr(path, '/');
            struct stat ds;
            if (sl && sl != path) { *sl = 0; if (stat(path, &ds) || !S_ISDIR(ds.st_mode)) e = ENOTDIR; }
        }
        free(path);
        if (fd < 0) {
            if (e == EISDIR || e == EINVAL) return WIC_HR_WIN32(5);
            return WIC_HR_WIN32(e == ENOENT ? 2 : e == ENOTDIR ? 3 : tt_errno_to_win(e));
        }
        if (st.st_size < 0) { close(fd); return E_OUTOFMEMORY; }
        this->fd = fd;
        fsize = (uint64_t)st.st_size;
        fpos = 0;
        kind = FILEFD;
        return S_OK;
    }
    HRESULT WINAPI InitializeFromMemory(BYTE *buf, DWORD n) override
    {
        if (!buf) return E_INVALIDARG;
        if (kind != NONE) return WINCODEC_ERR_WRONGSTATE;
        mem = buf; size = n; pos = 0; kind = MEM;
        return S_OK;
    }
    HRESULT WINAPI WIC_NOSP InitializeFromIStreamRegion(IStream_ *s, uint64_t o, uint64_t m) override
    {
        if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
        if (kind != NONE) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICStream_ *>(this));
        { tt::AppCall app; s->AddRef(); }
        inner = s; off = o; max = m; rpos = 0; kind = REGION;
        return S_OK;
    }
};
}

[[gnu::noinline]] HRESULT wic_create_stream(IWICStream_ **out)
{
    if (!out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    WicStream *s = new (std::nothrow) WicStream();
    if (!s) return E_OUTOFMEMORY;
    if (!s->register_live()) { s->Release(); return E_OUTOFMEMORY; }
    IWICStream_ *iface = s;
    if (!wic_poke_val(out, iface)) { s->Release(); return E_INVALIDARG; }
    return S_OK;
}

static IWICStream_ *stream_from_fd(int fd, uint64_t fsize)
{
    WicStream *s = new (std::nothrow) WicStream();
    if (!s) { close(fd); return nullptr; }
    s->fd = fd; s->fsize = fsize; s->fpos = 0; s->kind = WicStream::FILEFD;
    if (!s->register_live()) { s->Release(); return nullptr; }
    return s;
}

static IWICStream_ *stream_from_buf(BYTE *buf, size_t n)
{
    WicStream *s = new (std::nothrow) WicStream();
    if (!s) { free(buf); return nullptr; }
    s->owned_buf = buf;
    s->mem = buf; s->size = n; s->kind = WicStream::MEM;
    if (!s->register_live()) { s->Release(); return nullptr; }
    return s;
}

/* Does the data end before its format's end? PNG without IEND, JPEG without EOI, GIF without its trailer, BMP
 * shorter than bfSize. Other formats: no (the size is taken as it is). */
static bool stream_data_incomplete(const BYTE *p, size_t n)
{
    if (n >= 8 && !memcmp(p, "\x89PNG", 4)) return n < 12 || memcmp(p + n - 8, "IEND", 4);
    if (n >= 2 && p[0] == 0xFF && p[1] == 0xD8) return n < 4 || p[n - 2] != 0xFF || p[n - 1] != 0xD9;
    if (n >= 6 && !memcmp(p, "GIF8", 4)) return p[n - 1] != 0x3B;
    if (n >= 6 && p[0] == 'B' && p[1] == 'M') return (size_t)(p[2] | p[3] << 8 | p[4] << 16 | (uint32_t)p[5] << 24) > n;
    return false;
}
/* A program stream's length, the stream left at its start: the end position, else Stat's size. Stat may fail, say 0
 * for an unknown length (some programs' streams) or claim more or less than there is; the end position may be
 * unavailable (a forward-only stream). false: neither is known. */
static bool stream_length(IStream_ *s, uint64_t *len)
{
    uint64_t end = 0;
    STATSTG_ st = {};
    bool have_end = SUCCEEDED(tt_istream_seek(s, 0, 2 /* STREAM_SEEK_END */, &end, true));
    if (have_end) (void)tt_istream_seek(s, 0, 0, nullptr, true);
    if (SUCCEEDED(tt_istream_stat(s, &st, sizeof(st), 1 /* STATFLAG_NONAME */, true))) {
        if (st.pwcsName) tt_CoTaskMemFree(st.pwcsName);   /* NONAME ignored */
    }
    *len = have_end && end ? end : st.cbSize ? st.cbSize : 0;
    return have_end || st.cbSize;
}
/* The first bytes of a program's stream (signature sniffing), from its start: never a Read crossing its end, a program's
 * stream may assert on that (the strict test stream of topic 215; gdiplus loads a 82-byte PNG through here). The
 * length is stream_length's; known and 0: an empty stream, no Read at its end; unknown: up to max. The position is left
 * wherever the Read leaves it. */
HRESULT wic_stream_head(IStream_ *s, BYTE *head, ULONG max, ULONG *got)
{
    *got = 0;
    if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
    uint64_t size = 0;
    HRESULT hr = tt_istream_seek(s, 0, 0, nullptr, true);
    if (FAILED(hr)) return hr;
    if (!stream_length(s, &size)) size = max;
    ULONG want = size < max ? (ULONG)size : max;
    if (!want) return S_OK;
    size_t got_sz = 0;
    hr = tt_istream_read_exact(s, head, want, &got_sz, S_OK, /*dst_is_guest=*/false, /*check_iunk=*/true, /*allow_partial_loop=*/true, 3, /*clamp_overread=*/true);
    if (FAILED(hr)) { *got = 0; return hr; }
    *got = (ULONG)got_sz;
    return S_OK;
}
static WicStream *wic_stream_try_pin(IStream_ *s)
{
    if (!s) return nullptr;
    tt::SysvScopedLock l(g_wic_stream_lock);
    auto &live = wic_live_streams();
    if (!live.count(static_cast<const void *>(s))) return nullptr;
    WicStream *ws = static_cast<WicStream *>(static_cast<IWICStream_ *>(s));
    return ws->try_addref() ? ws : nullptr;
}
namespace {
struct wic_bytes_buf : wic_bytes {
    tt::TryBuf buf;
};
}
HRESULT wic_stream_bytes(IStream_ *s, std::shared_ptr<wic_bytes> &out, bool exact_size)
{
    if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
    if (WicStream *ws = wic_stream_try_pin(s)) {
        if (ws->kind == WicStream::MEM) {
            auto b = tt::try_make_shared<wic_bytes_buf>();
            if (!b) { ws->Release(); return E_OUTOFMEMORY; }
            b->p = ws->mem; b->n = ws->size; b->keep = (tt::IUnknown *)(IWICStream_ *)ws;   /* keeps the reference */
            out = std::move(b);
            return S_OK;
        }
        if (ws->kind == WicStream::FILEFD) {
            auto b = tt::try_make_shared<wic_bytes_buf>();
            if (!b || ws->fsize > SIZE_MAX) { ws->Release(); return E_OUTOFMEMORY; }
            if (ws->fsize) {
                constexpr size_t kChunk = 65536;
                BYTE *chunk = (BYTE *)malloc(kChunk);
                if (!chunk) { ws->Release(); return E_OUTOFMEMORY; }
                uint64_t off = 0;
                while (off < ws->fsize) {
                    size_t ask = (size_t)std::min<uint64_t>(kChunk, ws->fsize - off);
                    ssize_t r = tt_pread_some(ws->fd, chunk, ask, off);
                    if (r < 0) { int e = errno; free(chunk); ws->Release(); return WIC_HR_WIN32(tt_errno_to_win(e)); }
                    if (r == 0) break;
                    if (!b->buf.append(chunk, (size_t)r)) { free(chunk); ws->Release(); return E_OUTOFMEMORY; }
                    off += (uint64_t)r;
                }
                free(chunk);
            }
            ws->Release();
            b->p = (const BYTE *)b->buf.data(); b->n = b->buf.size();
            out = std::move(b);
            return S_OK;
        }
        ws->Release();
    }
    (void)tt_istream_seek(s, 0, 0, nullptr, true);
    /* With a known size, no Read at the end: the parts stop at the size, as Windows' decoders never read at or past
     * the end of the stream (bug: Reads until one returned nothing, which is a Read at the end; Guild Wars 2's own
     * IStream over an array asserts on it: "Index: 332324, Count: 332324" decoding its splash image). Without one
     * (no end position, Stat fails or says 0), until a Read returns nothing. Windows' decoders ignore Stat and read
     * what the format needs: the end position comes first (a Stat claiming less or more than there is), and data that
     * ends short of its format's end at the size (a growing or lazily sized stream) goes on to the end of the stream
     * as without a size (stream_data_incomplete). Grow via fallible TryBuf so real OOM returns E_OUTOFMEMORY. */
    uint64_t size = 0;
    if (!stream_length(s, &size)) size = 0;
    tt::Box<tt::TryBuf> raw_buf;
    if (!raw_buf) return E_OUTOFMEMORY;
    HRESULT ret = tt_istream_read_all(s, *raw_buf, size ? size : ~0ull, false, 3, /*clamp_overread=*/size != 0);
    if (SUCCEEDED(ret) && size && !exact_size && stream_data_incomplete((const BYTE *)raw_buf->data(), raw_buf->size())) {
        constexpr size_t kChunk = 4096u;
        BYTE chunk[kChunk];
        for (;;) {
            size_t got = 0;
            HRESULT hr = tt_istream_read_exact(s, chunk, kChunk, &got, S_FALSE, false, true, true);
            if (got && !raw_buf->append(chunk, got)) { ret = E_OUTOFMEMORY; break; }
            if (FAILED(hr) || !got || hr == S_FALSE) break;   /* past the claimed size: an error is the end */
        }
    }
    if (SUCCEEDED(ret)) {
        auto b = tt::try_make_shared<wic_bytes_buf>();
        if (!b) {
            ret = E_OUTOFMEMORY;
        } else {
            b->buf = std::move(*raw_buf);
            b->p = (const BYTE *)b->buf.data(); b->n = b->buf.size();
            out = std::move(b);
        }
    }
    return ret;
}

HRESULT wic_stream_write(IStream_ *s, const void *p, size_t n)
{
    if (!tt_probe_com_iface(s, 5, true)) return E_INVALIDARG;
    if (!n) return S_OK;
    return tt_istream_write_exact(s, p, n, nullptr, WINCODEC_ERR_STREAMWRITE, /*src_is_guest=*/false, /*check_iunk=*/true);
}

/* ===================================================================== palette */
std::vector<WICColor> wic_predefined_palette(DWORD type, bool transparent, bool *ok)
{
    static const DWORD halftone[8] = { 0xc0c0c0, 0x808080, 0x800000, 0x008000, 0x000080, 0x808000, 0x800080, 0x008080 };
    std::vector<WICColor> c;
    *ok = true;
    auto cube = [&](const BYTE *r, int nr, const BYTE *g, int ng, const BYTE *b, int nb) {
        for (int i = 0; i < nr * ng * nb; i++)
            c.push_back(0xff000000u | (WICColor)r[i / (nb * ng)] << 16 | (WICColor)g[(i / nb) % ng] << 8 | b[i % nb]);
    };
    switch (type) {
    case WICBitmapPaletteTypeFixedBW: c = { 0xff000000u, 0xffffffffu }; break;
    case WICBitmapPaletteTypeFixedHalftone8:
        for (int i = 0; i < 8; i++) c.push_back(0xff000000u | (i & 1 ? 0xff : 0) | (i & 2 ? 0xff00 : 0) | (i & 4 ? 0xff0000 : 0));
        for (int i = 0; i < 8; i++) c.push_back(0xff000000u | halftone[i]);
        break;
    case WICBitmapPaletteTypeFixedHalftone27: { static const BYTE v[] = { 0, 0x80, 0xff }; cube(v, 3, v, 3, v, 3); c.push_back(0xffc0c0c0u); break; }
    case WICBitmapPaletteTypeFixedHalftone64: {
        static const BYTE v[] = { 0, 0x55, 0xaa, 0xff }; cube(v, 4, v, 4, v, 4);
        for (int i = 0; i < 8; i++) c.push_back(0xff000000u | halftone[i]);
        break;
    }
    case WICBitmapPaletteTypeFixedHalftone125: { static const BYTE v[] = { 0, 0x40, 0x80, 0xbf, 0xff }; cube(v, 5, v, 5, v, 5); c.push_back(0xffc0c0c0u); break; }
    case WICBitmapPaletteTypeFixedHalftone216: {
        static const BYTE v[] = { 0, 0x33, 0x66, 0x99, 0xcc, 0xff }; cube(v, 6, v, 6, v, 6);
        for (int i = 0; i < 8; i++) c.push_back(0xff000000u | halftone[i]);
        break;
    }
    case WICBitmapPaletteTypeFixedHalftone252: {
        static const BYTE rb[] = { 0, 0x33, 0x66, 0x99, 0xcc, 0xff }, g[] = { 0, 0x2b, 0x55, 0x80, 0xaa, 0xd5, 0xff };
        cube(rb, 6, g, 7, rb, 6);
        break;
    }
    case WICBitmapPaletteTypeFixedHalftone256: {
        static const BYTE rg[] = { 0, 0x24, 0x49, 0x6d, 0x92, 0xb6, 0xdb, 0xff }, b[] = { 0, 0x55, 0xaa, 0xff };
        cube(rg, 8, rg, 8, b, 4);
        break;
    }
    case WICBitmapPaletteTypeFixedGray4: for (int i = 0; i < 4; i++) c.push_back(0xff000000u | 0x555555u * i); break;
    case WICBitmapPaletteTypeFixedGray16: for (int i = 0; i < 16; i++) c.push_back(0xff000000u | 0x111111u * i); break;
    case WICBitmapPaletteTypeFixedGray256: for (int i = 0; i < 256; i++) c.push_back(0xff000000u | 0x010101u * i); break;
    default: *ok = false; return c;
    }
    bool allow_transp = type != WICBitmapPaletteTypeFixedBW && type != WICBitmapPaletteTypeFixedGray4 &&
                        type != WICBitmapPaletteTypeFixedGray16 && type != WICBitmapPaletteTypeFixedGray256;
    if (transparent && allow_transp) { if (c.size() < 256) c.push_back(0); else c[255] = 0; }
    return c;
}

namespace {
class Palette final : public tt::Com<Palette, IWICPalette_> {
public:
    WICColor *colors = nullptr;
    size_t ncolors = 0;
    DWORD type = WICBitmapPaletteTypeCustom;
    uint64_t meta = (uint64_t)WICBitmapPaletteTypeCustom << 32;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Palette() { free(colors); pthread_mutex_destroy(&lock); }
    static bool copy_colors_fallible(const WICColor *src, size_t n, WICColor **out, bool guest = false, bool *faulted = nullptr)
    {
        *out = nullptr;
        if (faulted) *faulted = false;
        if (!n) return true;
        if (n > SIZE_MAX / sizeof(WICColor)) return false;
        WICColor *p = (WICColor *)malloc(n * sizeof(WICColor));
        if (!p) return false;
        if (guest) {
            if (!tt_peek_copy(p, src, n * sizeof(WICColor))) {
                free(p);
                if (faulted) *faulted = true;
                return false;
            }
        } else {
            memcpy(p, src, n * sizeof(WICColor));
        }
        *out = p;
        return true;
    }
    void replace_colors_locked(WICColor *p, size_t n, DWORD t)
    {
        free(colors);
        colors = p; ncolors = n; type = t;
        __atomic_store_n(&meta, ((uint64_t)t << 32) | (uint32_t)n, __ATOMIC_RELEASE);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWICPalette }); }
    HRESULT WINAPI InitializePredefined(DWORD t, BOOL transparent) override
    {
        bool ok;
        std::vector<WICColor> c = wic_predefined_palette(t, transparent, &ok);
        if (!ok) return E_INVALIDARG;
        WICColor *p = nullptr;
        if (!copy_colors_fallible(c.data(), c.size(), &p)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock);
        replace_colors_locked(p, c.size(), t);
        return S_OK;
    }
    HRESULT WINAPI InitializeCustom(const WICColor *c, UINT n) override
    {
        /* probed first and fallibly allocated: avoids std::terminate under -fno-exceptions */
        if (n && (!c || (uint64_t)n * sizeof *c > SIZE_MAX || !tt_mem_readable(c, (size_t)n * sizeof *c))) return E_INVALIDARG;
        WICColor *p = nullptr;
        bool faulted = false;
        if (!copy_colors_fallible(c, n, &p, true, &faulted)) return faulted ? E_INVALIDARG : E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock);
        replace_colors_locked(p, n, WICBitmapPaletteTypeCustom);
        return S_OK;
    }
    HRESULT WINAPI InitializeFromBitmap(IWICBitmapSource_ *src, UINT n, BOOL transparent) override
    {
        if (!tt_probe_com_iface(src, 8, true) || n < 2 || n > 256) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICPalette_ *>(this));
        auto *px = new (std::nothrow) wic_buf();
        if (!px) return E_OUTOFMEMORY;
        tt::UnwindUndo px_undo(px, [](void *x) { delete static_cast<wic_buf *>(x); });
        UINT w, h, stride;
        HRESULT hr = wic_read_source(src, wic_pf_find(GUID_WICPixelFormat32bppBGRA), *px, w, h, stride);
        if (FAILED(hr)) { px_undo.end(); delete px; return hr; }
        std::vector<WICColor> c = wic_median_cut(px->p, stride, w, h, n, transparent);
        px_undo.end();
        delete px;
        if (c.empty()) return E_OUTOFMEMORY;
        WICColor *p = nullptr;
        if (!copy_colors_fallible(c.data(), c.size(), &p)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock);
        replace_colors_locked(p, c.size(), WICBitmapPaletteTypeCustom);
        return S_OK;
    }
    HRESULT WINAPI InitializeFromPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 10, true)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICPalette_ *>(this));
        DWORD t; std::vector<WICColor> c = wic_palette_get(p, &t);
        WICColor *buf = nullptr;
        if (!copy_colors_fallible(c.data(), c.size(), &buf)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock);
        replace_colors_locked(buf, c.size(), t);
        return S_OK;
    }
    HRESULT WINAPI WIC_NOSP GetType(DWORD *t) override
    {
        if (!t) return E_INVALIDARG;
        DWORD v = (DWORD)(__atomic_load_n(&meta, __ATOMIC_ACQUIRE) >> 32);
        return wic_poke_val(t, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP GetColorCount(UINT *n) override
    {
        if (!n) return E_INVALIDARG;
        UINT v = (UINT)(__atomic_load_n(&meta, __ATOMIC_ACQUIRE) & 0xffffffffu);
        return wic_poke_val(n, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetColors(UINT n, WICColor *c, UINT *actual) override
    {
        if (!c || !actual || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        WICColor stack_buf[256];
        WICColor *heap_buf = nullptr;
        UINT k = 0;
        {
            tt::SysvScopedLock l(lock);
            k = std::min<UINT>(n, (UINT)ncolors);
            if (k <= 256) {
                if (k) memcpy(stack_buf, colors, (size_t)k * sizeof(WICColor));
            } else {
                if (!copy_colors_fallible(colors, k, &heap_buf)) return E_OUTOFMEMORY;
            }
        }
        size_t bytes = (size_t)k * sizeof(WICColor);
        if (k && (!tt_mem_writable(c, bytes) || !tt_probe_poke_copy(c, k <= 256 ? stack_buf : heap_buf, bytes))) {
            free(heap_buf);
            return E_INVALIDARG;
        }
        free(heap_buf);
        return tt_probe_poke_copy(actual, &k, sizeof(k)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP IsBlackWhite(BOOL *r) override
    {
        if (!r) return E_INVALIDARG;
        DWORD t = (DWORD)(__atomic_load_n(&meta, __ATOMIC_ACQUIRE) >> 32);
        BOOL v = t == WICBitmapPaletteTypeFixedBW;
        return wic_poke_val(r, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP IsGrayscale(BOOL *r) override
    {
        if (!r) return E_INVALIDARG;
        uint64_t m = __atomic_load_n(&meta, __ATOMIC_ACQUIRE);
        DWORD t = (DWORD)(m >> 32);
        UINT nc = (UINT)(m & 0xffffffffu);
        /* an empty palette (new, or custom with no colours) counts as gray (Win11 26100) */
        BOOL v = t == WICBitmapPaletteTypeFixedBW || t == WICBitmapPaletteTypeFixedGray4 || t == WICBitmapPaletteTypeFixedGray16 ||
            t == WICBitmapPaletteTypeFixedGray256 || (t == WICBitmapPaletteTypeCustom && nc == 0);
        return wic_poke_val(r, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI HasAlpha(BOOL *r) override
    {
        if (!r) return E_INVALIDARG;
        BOOL v = FALSE;
        {
            tt::ScopedLock l(lock);
            for (size_t i = 0; i < ncolors; i++) if ((colors[i] >> 24) != 0xff) { v = TRUE; break; }
        }
        return wic_poke_val(r, v) ? S_OK : E_INVALIDARG;
    }
};
}

HRESULT wic_create_palette(IWICPalette_ **out)
{
    if (!out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    Palette *p = new (std::nothrow) Palette();
    if (!p) return E_OUTOFMEMORY;
    IWICPalette_ *iface = p;
    if (!wic_poke_val(out, iface)) { p->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT wic_palette_set(IWICPalette_ *p, const WICColor *c, UINT n, DWORD type)
{
    if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG;
    WICColor *gc = nullptr;
    if (n && c) {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WICColor), &cb)) return E_OUTOFMEMORY;
        gc = (WICColor *)tt_heap_alloc(cb, false);
        if (!gc) return E_OUTOFMEMORY;
        memcpy(gc, c, cb);
    }
    tt::UnwindUndo gc_undo(gc, [](void *x) { if (x) tt_heap_free(x); });
    HRESULT hr;
    { tt::AppCall app; hr = p->InitializeCustom(gc, n); }
    gc_undo.end();
    if (gc) tt_heap_free(gc);
    if (SUCCEEDED(hr) && type != WICBitmapPaletteTypeCustom) {
        bool match = false;
        {
            bool ok; std::vector<WICColor> pre = wic_predefined_palette(type, false, &ok);
            match = ok && pre.size() == n && !memcmp(pre.data(), c, n * 4);
        }
        if (match) { tt::AppCall app; p->InitializePredefined(type, FALSE); }
    }
    return hr;
}
std::vector<WICColor> wic_palette_get(IWICPalette_ *p, DWORD *type)
{
    if (type) *type = WICBitmapPaletteTypeCustom;
    if (!tt_probe_com_iface(p, 10, true)) return {};
    UINT n = 0;
    if (type) {
        DWORD t_out = WICBitmapPaletteTypeCustom;
        { tt::AppCall app; p->GetType(&t_out); }
        *type = t_out;
    }
    HRESULT hr;
    { tt::AppCall app; hr = p->GetColorCount(&n); }
    size_t bytes = 0;
    if (hr != S_OK || !n || !tt::checked_mul((size_t)n, sizeof(WICColor), &bytes)) return {};
    auto *gc = (WICColor *)tt_heap_alloc(bytes, true);
    if (!gc) return {};
    tt::UnwindUndo gc_undo(gc, tt_heap_free);
    UINT got = 0;
    { tt::AppCall app; hr = p->GetColors(n, gc, &got); }
    std::vector<WICColor> c;
    if (hr == S_OK) {
        UINT cnt = std::min(got, n);
        if (cnt && tt::try_alloc_probe((size_t)cnt * sizeof(WICColor))) {
            c.reserve(cnt);
            c.assign(gc, gc + cnt);
        }
    }
    gc_undo.end();
    tt_heap_free(gc);
    return c;
}

/* ===================================================================== bitmaps */
HRESULT wic_read_source(IWICBitmapSource_ *src, const wic_pf *want, wic_buf &out, UINT &w, UINT &h, UINT &stride,
                        std::vector<WICColor> *pal, const WICRect *rc)
{
    if (!tt_probe_com_iface(src, 8, true)) return E_INVALIDARG;
    GUID g; UINT sw, sh;
    HRESULT hr;
    { tt::AppCall app; hr = src->GetSize(&sw, &sh); }
    if (FAILED(hr)) return hr;
    { tt::AppCall app; hr = src->GetPixelFormat(&g); }
    if (FAILED(hr)) return hr;
    WICRect r = { 0, 0, (INT)sw, (INT)sh };
    if (rc && !tt_peek_copy(&r, rc, sizeof(r))) return E_INVALIDARG;
    w = r.Width; h = r.Height;
    const wic_pf *spf = wic_pf_find(g);
    if (!spf || !spf->bpp) return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
    tt::BoxVec<WICColor> spal;
    if (!spal.v) return E_OUTOFMEMORY;
    if (spf->flags & PF_INDEXED) {
        IWICPalette_ *p = nullptr;
        if (FAILED(hr = wic_create_palette(&p)) || !p) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        tt::UnwindUndo p_undo(p, [](void *x) { ((IWICPalette_ *)x)->Release(); });
        HRESULT phr;
        { tt::AppCall app; phr = src->CopyPalette(p); }
        if (phr == S_OK) *spal.v = wic_palette_get(p);
        p_undo.end();
        p->Release();
    }
    if (!want) want = spf;
    uint64_t sstride64 = 0;   /* 64-bit: a 128 bpp row of 2^28 pixels is 4 GiB */
    /* review R2: each copy at most 2 GiB (1 GiB in a 32-bit process, WIC_ALLOC_MAX), both from calloc (wic_buf) so
     * that a failure is E_OUTOFMEMORY (a std::vector that cannot allocate terminates the process) */
    size_t ssize, dsize;
    if (!tt_dib_stride(w, spf->bpp, &sstride64) || !wic_alloc_size(sstride64, h, 1, &ssize) || !tt::can_alloc_hw(ssize)) return E_OUTOFMEMORY;
    UINT sstride = (UINT)sstride64;
    if (want == spf) {
        stride = sstride;
        if (w && h) {
            BYTE *gbuf = (BYTE *)tt_heap_alloc(ssize ? ssize : 1, true);
            if (!gbuf) return E_OUTOFMEMORY;
            tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
            { tt::AppCall app; hr = src->CopyPixels(&r, stride, (UINT)ssize, gbuf); }
            if (FAILED(hr)) { gbuf_undo.end(); tt_heap_free(gbuf); return hr; }
            if (!out.alloc(ssize)) { gbuf_undo.end(); tt_heap_free(gbuf); return E_OUTOFMEMORY; }
            if (ssize) memcpy(out.p, gbuf, ssize);
            gbuf_undo.end();
            tt_heap_free(gbuf);
        } else if (!out.alloc(ssize)) {
            return E_OUTOFMEMORY;
        }
        if (pal) *pal = std::move(*spal.v);
        return S_OK;
    }
    if (!wic_can_convert(spf, want)) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    uint64_t dstride64 = 0;
    if (!tt_dib_stride(w, want->bpp, &dstride64) || !wic_alloc_size(dstride64, h, 1, &dsize) || !tt::can_alloc_hw(dsize)) return E_OUTOFMEMORY;   /* the converted copy too */
    BYTE *tmp = (BYTE *)tt_heap_alloc(ssize ? ssize : 1, true);
    if (!tmp) return E_OUTOFMEMORY;
    tt::UnwindUndo tmp_undo(tmp, tt_heap_free);
    if (w && h) {
        { tt::AppCall app; hr = src->CopyPixels(&r, sstride, (UINT)ssize, tmp); }
        if (FAILED(hr)) { tmp_undo.end(); tt_heap_free(tmp); return hr; }
    }
    stride = wic_default_stride(want->bpp, w);
    if (!out.alloc(dsize)) { tmp_undo.end(); tt_heap_free(tmp); return E_OUTOFMEMORY; }
    wic_convert(spf, tmp, sstride, want, out.p, stride, w, h, spal.v->data(), (UINT)spal.v->size(), nullptr, 0, 0);
    tmp_undo.end();
    tt_heap_free(tmp);
    if (pal) pal->clear();
    return S_OK;
}

namespace {
class Bitmap;
class BitmapLock final : public tt::Com<BitmapLock, IWICBitmapLock_> {
public:
    struct MilSub final : IMILBitmapLock_ {
        BitmapLock *outer;
        explicit MilSub(BitmapLock *o) : outer(o) {}
        HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI WIC_NOSP Release() override { return outer->Release(); }
        HRESULT WINAPI WIC_NOSP GetSize(UINT *w, UINT *h) override { return outer->GetSize(w, h); }
        HRESULT WINAPI WIC_NOSP GetStride(UINT *s) override { return outer->GetStride(s); }
        HRESULT WINAPI WIC_NOSP GetDataPointer(UINT *size, BYTE **data) override { return outer->GetDataPointer(size, data); }
        HRESULT WINAPI GetPixelFormat(int *f) override;
    };
    MilSub mil{this};
    Bitmap *bmp; WICRect rc; bool write;
    BitmapLock(Bitmap *b, const WICRect &r, bool w);
    ~BitmapLock();
    HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!wic_poke_null(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof(g))) return E_INVALIDARG;
        if (g == IID_IMILBitmapLock) {
            AddRef();
            void *iface = static_cast<IMILBitmapLock_ *>(&mil);
            if (!wic_poke_val(out, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, out, { &IID_IWICBitmapLock });
    }
    HRESULT WINAPI GetSize(UINT *w, UINT *h) override;
    HRESULT WINAPI GetStride(UINT *s) override;
    HRESULT WINAPI GetDataPointer(UINT *size, BYTE **data) override;
    HRESULT WINAPI GetPixelFormat(GUID *f) override;
};

static int wic_guid_to_mil_format(const GUID &g)
{
    static const GUID base = GUID_WICPixelFormatDontCare;
    if (memcmp(&g, &base, 15) == 0) return (int)((const BYTE *)&g)[15];
    return 0;
}

class Bitmap final : public tt::Com<Bitmap, IWICBitmap_> {
public:
    struct MilSub final : IMILBitmap_ {
        Bitmap *outer;
        explicit MilSub(Bitmap *o) : outer(o) {}
        HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI WIC_NOSP Release() override { return outer->Release(); }
        HRESULT WINAPI WIC_NOSP GetSize(UINT *pw, UINT *ph) override { return outer->GetSize(pw, ph); }
        HRESULT WINAPI WIC_NOSP GetPixelFormat(int *f) override { int v = wic_guid_to_mil_format(outer->fmt); return wic_poke_val(f, v) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override { return outer->GetResolution(x, y); }
        HRESULT WINAPI CopyPalette(IWICPalette_ *p) override { return outer->CopyPalette(p); }
        HRESULT WINAPI CopyPixels(const WICRect *rc, UINT st, UINT sz, BYTE *buf) override { return outer->CopyPixels(rc, st, sz, buf); }
        HRESULT WINAPI WIC_NOSP unknown1(void **out) override { if (out) (void)wic_poke_null(out); return E_NOTIMPL; }
        HRESULT WINAPI WIC_NOSP Lock(const WICRect *rc, DWORD flags, IMILBitmapLock_ **out) override
        {
            if (!wic_poke_null((void **)out)) return E_INVALIDARG;
            IWICBitmapLock_ *wl = nullptr;
            HRESULT hr = outer->Lock(rc, flags, &wl);
            if (FAILED(hr)) return hr;
            hr = wl->QueryInterface(IID_IMILBitmapLock, (void **)out);
            wl->Release();
            return hr;
        }
        HRESULT WINAPI Unlock(IMILBitmapLock_ *l) override { if (!l) return E_INVALIDARG; return S_OK; }
        HRESULT WINAPI SetPalette(IWICPalette_ *p) override { return outer->SetPalette(p); }
        HRESULT WINAPI SetResolution(double x, double y) override { return outer->SetResolution(x, y); }
        HRESULT WINAPI AddDirtyRect(const WICRect *) override { return S_OK; }
    };
    MilSub mil{this};
    UINT w = 0, h = 0, stride = 0;
    const wic_pf *pf = nullptr;
    GUID fmt;
    BYTE *data = nullptr;
    void *view = nullptr;       /* WICCreateBitmapFromSection: the mapped view */
    std::vector<WICColor> pal;
    bool has_pal = false;
    DWORD pal_type = WICBitmapPaletteTypeCustom;
    double dx = 0, dy = 0;
    int readers = 0; bool writer = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Bitmap()
    {
        if (view) { typedef BOOL (WINAPI *unmap_fn)(void *); static void *um_slot_; auto um = (unmap_fn)tt_cached_builtin(&um_slot_, "kernel32", "UnmapViewOfFile"); if (um) um(view); }
        else if (data) tt_heap_free(data);
    }
    HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!wic_poke_null(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof(g))) return E_INVALIDARG;
        if (g == IID_IMILBitmap || g == IID_IMILBitmapSource) {
            AddRef();
            void *iface = static_cast<IMILBitmap_ *>(&mil);
            if (!wic_poke_val(out, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, out, { &IID_IWICBitmap, &IID_IWICBitmapSource });
    }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *pw, UINT *ph) override { return wic_poke_pair(pw, w, ph, h) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override { return wic_poke_val(f, fmt) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override { return wic_poke_pair(x, dx, y, dy) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI CopyPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmap_ *>(this));
        std::vector<WICColor> snap;
        DWORD snap_type = WICBitmapPaletteTypeCustom;
        {
            tt::SysvScopedLock l(lock);
            /* an indexed bitmap always has a palette, empty until set (Win11 26100) */
            if (!has_pal && !(pf->flags & PF_INDEXED)) return WINCODEC_ERR_PALETTEUNAVAILABLE;
            if (!pal.empty() && !tt::try_vec_grow(snap, pal.size())) return E_OUTOFMEMORY;
            snap = pal;
            snap_type = pal_type;
        }
        return wic_palette_set(p, snap.data(), (UINT)snap.size(), snap_type);
    }
    HRESULT WINAPI CopyPixels(const WICRect *rc, UINT st, UINT size, BYTE *buf) override
    {
        /* Windows: an empty rectangle is invalid for a bitmap (as in Lock; a negative one overflows first) */
        WICRect r_in{};
        if (rc) {
            if (!tt_peek_copy(&r_in, rc, sizeof(r_in))) return E_INVALIDARG;
            if (r_in.X >= 0 && r_in.Y >= 0 && r_in.Width >= 0 && r_in.Height >= 0 && (!r_in.Width || !r_in.Height))
                return E_INVALIDARG;
        }
        return wic_copy_rect(data, stride, w, h, pf->bpp, rc ? &r_in : nullptr, st, size, buf);
    }
    HRESULT WINAPI Lock(const WICRect *rc, DWORD flags, IWICBitmapLock_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        if (!(flags & (WICBitmapLockRead | WICBitmapLockWrite))) return E_INVALIDARG;
        WICRect r = { 0, 0, (INT)w, (INT)h };
        if (rc && !tt_peek_copy(&r, rc, sizeof(r))) return E_INVALIDARG;
        if (r.X < 0 || r.Y < 0 || r.Width < 0 || r.Height < 0)
            return WIC_E_OVERFLOW;
        if (r.Width == 0 || r.Height == 0 || (uint64_t)r.X + r.Width > w || (uint64_t)r.Y + r.Height > h)
            return E_INVALIDARG;
        bool wr = flags & WICBitmapLockWrite;
        {
            tt::SysvScopedLock l(lock);
            if (writer || (wr && readers)) return WINCODEC_ERR_ALREADYLOCKED;
            if (wr) writer = true; else readers++;
        }
        BitmapLock *lk = new (std::nothrow) BitmapLock(this, r, wr);
        if (!lk) {
            tt::SysvScopedLock l(lock);
            if (wr) writer = false; else readers--;
            return E_OUTOFMEMORY;
        }
        IWICBitmapLock_ *iface = lk;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) {
            lk->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 10, true)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmap_ *>(this));
        DWORD t; std::vector<WICColor> c = wic_palette_get(p, &t);
        tt::SysvScopedLock l(lock);
        pal = std::move(c); pal_type = t; has_pal = true;
        return S_OK;
    }
    HRESULT WINAPI SetResolution(double x, double y) override { dx = x; dy = y; return S_OK; }
};

BitmapLock::BitmapLock(Bitmap *b, const WICRect &r, bool w) : bmp(b), rc(r), write(w) { b->AddRef(); }
BitmapLock::~BitmapLock()
{
    { tt::SysvScopedLock l(bmp->lock); if (write) bmp->writer = false; else bmp->readers--; }
    bmp->Release();
}
HRESULT WINAPI WIC_NOSP BitmapLock::GetSize(UINT *w, UINT *h)
{
    UINT rw = (UINT)rc.Width, rh = (UINT)rc.Height;
    return wic_poke_pair(w, rw, h, rh) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI WIC_NOSP BitmapLock::GetStride(UINT *s) { return wic_poke_val(s, bmp->stride) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI WIC_NOSP BitmapLock::GetDataPointer(UINT *size, BYTE **data)
{
    UINT sz = bmp->stride * (rc.Height - 1) + wic_row_bytes(bmp->pf->bpp, rc.Width);
    BYTE *ptr = bmp->data + (size_t)bmp->stride * rc.Y + (size_t)rc.X * bmp->pf->bpp / 8;
    return wic_poke_pair(size, sz, data, ptr) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI WIC_NOSP BitmapLock::GetPixelFormat(GUID *f) { return wic_poke_val(f, bmp->fmt) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI WIC_NOSP BitmapLock::MilSub::GetPixelFormat(int *f)
{
    int v = wic_guid_to_mil_format(outer->bmp->fmt);
    return wic_poke_val(f, v) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT new_bitmap(UINT w, UINT h, const GUID &fmt, Bitmap **out)
{
    *out = nullptr;
    const wic_pf *pf = wic_pf_find(fmt);
    if (!pf || !pf->bpp) return WINCODEC_ERR_COMPONENTNOTFOUND;
    if (!w || !h) return E_INVALIDARG;
    uint64_t stride = 0;
    size_t size = 0;
    if (!tt_dib_stride(w, pf->bpp, &stride) || stride > 0xffffffffull || !wic_alloc_size(stride, h, 1, &size)) return WIC_E_OVERFLOW;
    if (!tt::can_alloc_hw(size)) return E_OUTOFMEMORY;
    BYTE *d = (BYTE *)tt_heap_alloc(size, true);
    if (!d) return E_OUTOFMEMORY;
    Bitmap *b = new (std::nothrow) Bitmap();
    if (!b) { tt_heap_free(d); return E_OUTOFMEMORY; }
    b->w = w; b->h = h; b->stride = (UINT)stride; b->pf = pf; b->fmt = fmt; b->data = d;
    Bitmap *iface = b;
    if (!wic_poke_val(out, iface)) {
        b->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
}

HRESULT wic_create_bitmap_mem(UINT w, UINT h, const GUID &fmt, UINT stride, const BYTE *data, size_t size, IWICBitmap_ **out)
{
    Bitmap *b;
    HRESULT hr = new_bitmap(w, h, fmt, &b);
    if (FAILED(hr)) return hr;
    if (data) {
        size_t rb = wic_row_bytes(b->pf->bpp, w);
        for (UINT y = 0; y < h; y++) {
            size_t copy = std::min<size_t>(rb, size - (size_t)y * stride);
            if (!tt_peek_copy(b->data + (size_t)y * b->stride, data + (size_t)y * stride, copy)) {
                b->Release();
                return E_INVALIDARG;
            }
        }
    }
    IWICBitmap_ *iface = b;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) {
        b->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ===================================================================== converter */
namespace {
class Converter final : public tt::Com<Converter, IWICFormatConverter_> {
public:
    bool default_only = false;
    bool init_attempted = false;
    IWICBitmapSource_ *src = nullptr;
    const wic_pf *spf = nullptr, *dpf = nullptr;
    std::vector<WICColor> spal, dpal;
    DWORD dpal_type = WICBitmapPaletteTypeCustom;
    double thr = 0;
    LONG own_refs_ = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    explicit Converter(bool def = false) : default_only(def) {}
    ~Converter() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Converter *>(p);
        if (!self || tt_unwind_ending) return;
        IWICBitmapSource_ *s = self->src;
        self->src = nullptr;
        delete self;
        if (s) tt::com_release_safe(s);
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWICFormatConverter, &IID_IWICBitmapSource }); }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *w, UINT *h) override
    {
        if (!w || !h) return E_INVALIDARG;
        if (!src) return WINCODEC_ERR_NOTINITIALIZED;
        if (!tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICFormatConverter_ *>(this));
        UINT lw = 0, lh = 0;
        HRESULT hr;
        { tt::AppCall app; hr = src->GetSize(&lw, &lh); }
        if (SUCCEEDED(hr) && !wic_poke_pair(w, lw, h, lh)) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override
    {
        if (!f) return E_INVALIDARG;
        if (!src) {
            GUID z = GUID_WICPixelFormatDontCare;
            return wic_poke_bytes(f, &z, sizeof(z)) ? WINCODEC_ERR_NOTINITIALIZED : E_INVALIDARG;
        }
        return wic_poke_bytes(f, dpf->guid, sizeof(*f)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override
    {
        if (!x || !y) return E_INVALIDARG;
        if (!src) return WINCODEC_ERR_NOTINITIALIZED;
        if (!tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICFormatConverter_ *>(this));
        double lx = 0, ly = 0;
        HRESULT hr;
        { tt::AppCall app; hr = src->GetResolution(&lx, &ly); }
        if (SUCCEEDED(hr) && !wic_poke_pair(x, lx, y, ly)) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI CopyPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG;
        if (!src) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICFormatConverter_ *>(this));
        if (!(dpf->flags & PF_INDEXED)) { tt::AppCall app; return src->CopyPalette(p); }
        return wic_palette_set(p, dpal.data(), (UINT)dpal.size(), dpal_type);
    }
    HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        if (!src) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICFormatConverter_ *>(this));
        UINT w, h;
        HRESULT hr;
        { tt::AppCall app; hr = src->GetSize(&w, &h); }
        if (FAILED(hr)) return hr;
        WICRect r;
        if ((hr = wic_check_rect(rc, w, h, dpf->bpp, stride, size, buf, &r)) != S_OK || !r.Width || !r.Height) return hr;
        if (spf == dpf && !(dpf->flags & PF_INDEXED)) { tt::AppCall app; return src->CopyPixels(&r, stride, size, buf); }
        /* tiles of at most 64Ki pixels and 1 MiB of source/dest per row, bands of rows up to 1 MiB: a wide
         * source (2^28 pixels of 128 bpp is a 4 GiB row) never needs a 32-bit stride it cannot have
         * or a giant buffer. Tile widths are multiples of 8 pixels: each starts on a destination byte. */
        if ((uint64_t)r.X + (UINT)r.Width > (uint64_t)INT_MAX + 1 ||
            (uint64_t)r.Y + (UINT)r.Height > (uint64_t)INT_MAX + 1)
            return WIC_E_OVERFLOW;
        UINT drb_full = wic_row_bytes(dpf->bpp, r.Width);
        uint64_t dspan = (uint64_t)stride * (uint64_t)(r.Height - 1) + drb_full;
        if (dspan > SIZE_MAX || !tt_mem_writable(buf, (size_t)dspan)) return E_INVALIDARG;
        const uint64_t max_bytes = 1u << 20;
        UINT max_bpp = std::max(spf->bpp, dpf->bpp);
        UINT tw = (UINT)std::min<uint64_t>({ (uint64_t)r.Width, 1u << 16, std::max<uint64_t>(8, (max_bytes * 8 / max_bpp) & ~7ull) });
        UINT sstride = wic_default_stride(spf->bpp, tw);
        UINT dtstride = wic_row_bytes(dpf->bpp, tw);
        UINT band = (UINT)std::max<uint64_t>(1, std::min<uint64_t>(r.Height, max_bytes / std::max(1u, std::max(sstride, dtstride))));
        BYTE *tmp = (BYTE *)tt_heap_alloc((size_t)sstride * band, true);
        if (!tmp) return E_OUTOFMEMORY;
        tt::UnwindUndo tmp_undo(tmp, tt_heap_free);
        tt::Box<wic_buf> dst_tmp;
        if (!dst_tmp || !dst_tmp->alloc((size_t)dtstride * band)) { tmp_undo.end(); tt_heap_free(tmp); return E_OUTOFMEMORY; }
        for (UINT x = 0; x < (UINT)r.Width; ) {
            UINT n = std::min<UINT>(tw, (UINT)r.Width - x);
            UINT drow = wic_row_bytes(dpf->bpp, n);
            for (UINT y = 0; y < (UINT)r.Height; ) {
                UINT rows = std::min<UINT>(band, (UINT)r.Height - y);
                WICRect sr = { (INT)((UINT)r.X + x), (INT)((UINT)r.Y + y), (INT)n, (INT)rows };
                { tt::AppCall app; hr = src->CopyPixels(&sr, sstride, sstride * rows, tmp); }
                if (FAILED(hr)) { tmp_undo.end(); tt_heap_free(tmp); return hr; }
                if (dpf->bpp < 8) memset(dst_tmp->p, 0, (size_t)dtstride * rows);
                wic_convert(spf, tmp, sstride, dpf, dst_tmp->p, dtstride, n, rows,
                            spal.data(), (UINT)spal.size(), dpal.data(), (UINT)dpal.size(), thr);
                BYTE *gbase = buf + (size_t)y * stride + (uint64_t)x * dpf->bpp / 8;
                if (x == 0 && n == (UINT)r.Width && stride == dtstride && drow == dtstride) {
                    if (!tt_poke_copy(gbase, dst_tmp->p, (size_t)dtstride * rows)) {
                        tmp_undo.end(); tt_heap_free(tmp); return E_INVALIDARG;
                    }
                } else {
                    for (UINT ry = 0; ry < rows; ry++) {
                        if (!tt_poke_copy(gbase + (size_t)ry * stride, dst_tmp->p + (size_t)ry * dtstride, drow)) {
                            tmp_undo.end(); tt_heap_free(tmp); return E_INVALIDARG;
                        }
                    }
                }
                y += rows;
            }
            x += n;
        }
        tmp_undo.end();
        tt_heap_free(tmp);
        return S_OK;
    }
    HRESULT WINAPI Initialize(IWICBitmapSource_ *s, const GUID *dst, DWORD dither, IWICPalette_ *pal, double threshold, DWORD pal_type) override
    {
        (void)dither;
        GUID dst_guid{};
        if (!tt_probe_com_iface(s, 8, true) || !dst || !tt_peek_copy(&dst_guid, dst, sizeof(dst_guid)) ||
            (pal && !tt_probe_com_iface(pal, 10, true)))
            return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICFormatConverter_ *>(this));
        struct InitState {
            std::vector<WICColor> spal, dpal;
            wic_buf px;
        };
        auto *st = new (std::nothrow) InitState();
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_undo(st, [](void *x) { delete static_cast<InitState *>(x); });
        {
            tt::SysvScopedLock l(lock);
            if (src || init_attempted) { st_undo.end(); delete st; return WINCODEC_ERR_WRONGSTATE; }
            init_attempted = true;
        }
        { tt::AppCall app; s->AddRef(); }
        tt::UnwindUndo s_undo(s, [](void *x) { tt::AppCall app; ((IWICBitmapSource_ *)x)->Release(); });
        IWICPalette_ *p = nullptr;
        tt::UnwindUndo p_undo(nullptr, [](void *x) { if (x) ((IWICPalette_ *)x)->Release(); });
        const wic_pf *a = nullptr, *b = nullptr;
        DWORD local_dpal_type = WICBitmapPaletteTypeCustom;
        GUID g;
        HRESULT res;
        { tt::AppCall app; res = s->GetPixelFormat(&g); }
        if (SUCCEEDED(res)) {
            if (!(a = wic_pf_find(g)) || !a->bpp || !(b = wic_pf_find(dst_guid)) || !b->bpp) res = WINCODEC_ERR_COMPONENTNOTFOUND;
            else if (a != b && !wic_can_convert(a, b)) res = WINCODEC_ERR_UNSUPPORTEDOPERATION;
        }
        if (SUCCEEDED(res) && (a->flags & PF_INDEXED)) {
            res = wic_create_palette(&p);
            if (SUCCEEDED(res) && p) {
                p_undo.held(p);
                HRESULT hr;
                { tt::AppCall app; hr = s->CopyPalette(p); }
                if (SUCCEEDED(hr)) st->spal = wic_palette_get(p);
                if (FAILED(hr) && a != b) res = hr;
            } else if (SUCCEEDED(res)) {
                res = E_OUTOFMEMORY;
            }
        }
        if (SUCCEEDED(res) && (b->flags & PF_INDEXED)) {
            if (pal) st->dpal = wic_palette_get(pal, &local_dpal_type);
            else if (pal_type == WICBitmapPaletteTypeCustom) {
                if (!(a->flags & PF_INDEXED)) res = E_INVALIDARG;
                else st->dpal = st->spal;
            } else if (pal_type == WICBitmapPaletteTypeMedianCut) {
                UINT w, h, st_stride;
                HRESULT hr = wic_read_source(s, wic_pf_find(GUID_WICPixelFormat32bppBGRA), st->px, w, h, st_stride);
                if (FAILED(hr)) res = hr;
                else {
                    st->dpal = wic_median_cut(st->px.p, st_stride, w, h, 1u << std::min<UINT>(8, b->bpp), threshold > 0);
                    if (st->dpal.empty()) res = E_OUTOFMEMORY;
                }
            } else {
                bool ok; st->dpal = wic_predefined_palette(pal_type, threshold > 0, &ok);
                if (!ok || st->dpal.size() > (1u << b->bpp)) res = E_INVALIDARG;
                else local_dpal_type = pal_type;
            }
            if (SUCCEEDED(res) && st->dpal.size() > (1u << b->bpp)) st->dpal.resize(1u << b->bpp);
        }
        p_undo.end();
        if (p) p->Release();
        if (SUCCEEDED(res)) {
            {
                tt::SysvScopedLock l(lock);
                spal = std::move(st->spal);
                dpal = std::move(st->dpal);
                dpal_type = local_dpal_type;
                spf = a; dpf = b; thr = threshold;
                src = s;
                s_undo.end();
            }
            st_undo.end();
            delete st;
        } else {
            st_undo.end();
            delete st;
            s_undo.end();
            tt::AppCall app; s->Release();
        }
        return res;
    }
    HRESULT WINAPI CanConvert(const GUID *s, const GUID *d, BOOL *can) override
    {
        GUID sg{}, dg{};
        if (!s || !d || !can || !tt_peek_copy(&sg, s, sizeof(sg)) || !tt_peek_copy(&dg, d, sizeof(dg)))
            return E_INVALIDARG;
        const wic_pf *a = wic_pf_find(sg), *b = wic_pf_find(dg);
        if (default_only) {
            if (!wic_default_can_convert(a, b)) {
                BOOL v = FALSE;
                return wic_poke_val(can, v) ? WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT : E_INVALIDARG;
            }
            BOOL v = TRUE;
            return wic_poke_val(can, v) ? S_OK : E_INVALIDARG;
        }
        BOOL v = (a && a->bpp && b && b->bpp && (a == b || wic_can_convert(a, b))) ? TRUE : FALSE;
        return wic_poke_val(can, v) ? S_OK : E_INVALIDARG;
    }
};
}

HRESULT wic_create_converter(IWICFormatConverter_ **out)
{
    if (!out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    Converter *c = new (std::nothrow) Converter();
    if (!c) return E_OUTOFMEMORY;
    IWICFormatConverter_ *iface = c;
    if (!wic_poke_val(out, iface)) { c->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* ===================================================================== source caching helper */
namespace {
/* the full source in its own format, fetched on first use */
struct SourceCache {
    wic_buf px; UINT w = 0, h = 0, stride = 0; bool done = false;
    HRESULT get(IWICBitmapSource_ *src, const wic_pf *pf)
    {
        if (done) return S_OK;
        HRESULT hr = wic_read_source(src, pf, px, w, h, stride);
        if (SUCCEEDED(hr)) done = true;
        return hr;
    }
    void adopt(SourceCache &o)
    {
        std::swap(px.p, o.px.p); std::swap(px.n, o.px.n);
        w = o.w; h = o.h; stride = o.stride; done = o.done;
    }
};
static inline void copy_bits(const BYTE *s, UINT sx, BYTE *d, UINT dx, UINT bpp)
{
    if (bpp >= 8) { memcpy(d + (size_t)dx * (bpp / 8), s + (size_t)sx * (bpp / 8), bpp / 8); return; }
    unsigned per = 8 / bpp, mask = (1u << bpp) - 1;
    unsigned v = (s[sx / per] >> (8 - bpp - bpp * (sx % per))) & mask;
    int sh = 8 - bpp - bpp * (dx % per);
    d[dx / per] = (BYTE)((d[dx / per] & ~(mask << sh)) | (v << sh));
}
}

/* ===================================================================== scaler */
namespace {
struct Taps {
    wic_buf start_buf, count_buf, off_buf, w_buf;
    int *start = nullptr, *count = nullptr;
    size_t *off = nullptr;
    float *w = nullptr;
};
static float cubic(float x)
{
    x = fabsf(x);
    if (x < 1) return 1.5f * x * x * x - 2.5f * x * x + 1;
    if (x < 2) return -0.5f * x * x * x + 2.5f * x * x - 4 * x + 2;
    return 0;
}
static bool make_taps(UINT sn, UINT dn, DWORD mode, Taps &t)
{
    if (!sn || !dn || sn > (UINT)INT_MAX) return false;
    size_t sb = 0, cb = 0, ob = 0;
    if (!wic_alloc_size(dn, sizeof(int), 1, &sb) || !wic_alloc_size(dn, sizeof(int), 1, &cb) ||
        !wic_alloc_size(dn, sizeof(size_t), 1, &ob) ||
        !t.start_buf.alloc(sb) || !t.count_buf.alloc(cb) || !t.off_buf.alloc(ob))
        return false;
    t.start = (int *)(void *)t.start_buf.p;
    t.count = (int *)(void *)t.count_buf.p;
    t.off = (size_t *)(void *)t.off_buf.p;
    double scale = (double)sn / dn;
    double support = mode == WICBitmapInterpolationModeHighQualityCubic ? std::max(1.0, scale) : 1.0;
    uint64_t total = 0;
    for (UINT i = 0; i < dn; i++) {
        double c = (i + 0.5) * scale - 0.5;
        int64_t lo, hi;
        if (mode == WICBitmapInterpolationModeFant) {
            lo = (int64_t)floor(i * scale);
            hi = (int64_t)ceil((i + 1) * scale) - 1;
            if (hi < lo) hi = lo;
        } else if (mode == WICBitmapInterpolationModeLinear) {
            lo = (int64_t)floor(c); hi = lo + 1;
        } else {
            lo = (int64_t)floor(c - 2.0 * support) + 1;
            hi = (int64_t)floor(c + 2.0 * support);
        }
        int s0 = (int)std::clamp<int64_t>(lo, 0, (int64_t)sn - 1);
        int s1 = (int)std::clamp<int64_t>(hi, 0, (int64_t)sn - 1);
        int cnt = s1 - s0 + 1;
        if (cnt <= 0 || __builtin_add_overflow(total, (uint64_t)cnt, &total)) return false;
        t.start[i] = s0;
        t.count[i] = cnt;
        t.off[i] = (size_t)(total - (uint64_t)cnt);
    }
    size_t wb = 0;
    if (!wic_alloc_size(total, sizeof(float), 1, &wb) || !t.w_buf.alloc(wb)) return false;
    t.w = (float *)(void *)t.w_buf.p;
    for (UINT i = 0; i < dn; i++) {
        double c = (i + 0.5) * scale - 0.5;
        int64_t lo, hi;
        double a = 0, b = 0;
        if (mode == WICBitmapInterpolationModeFant) {
            a = i * scale; b = (i + 1) * scale;
            lo = (int64_t)floor(a); hi = (int64_t)ceil(b) - 1;
            if (hi < lo) hi = lo;
        } else if (mode == WICBitmapInterpolationModeLinear) {
            lo = (int64_t)floor(c); hi = lo + 1;
        } else {
            lo = (int64_t)floor(c - 2.0 * support) + 1;
            hi = (int64_t)floor(c + 2.0 * support);
        }
        int s0 = t.start[i], cnt = t.count[i];
        float *wv = t.w + t.off[i];
        for (int64_t k = lo; k <= hi; k++) {
            float wt;
            if (mode == WICBitmapInterpolationModeFant) wt = (float)(std::min<double>(b, (double)(k + 1)) - std::max<double>(a, (double)k));
            else if (mode == WICBitmapInterpolationModeLinear) wt = (k == lo) ? (float)(1.0 - (c - (double)lo)) : (float)(c - (double)lo);
            else wt = cubic((float)(((double)k - c) / support));
            wv[(int)std::clamp<int64_t>(k, 0, (int64_t)sn - 1) - s0] += wt;
        }
        float sum = 0;
        for (int j = 0; j < cnt; j++) sum += wv[j];
        if (sum != 0) for (int j = 0; j < cnt; j++) wv[j] /= sum;
    }
    return true;
}

class Scaler final : public tt::Com<Scaler, IWICBitmapScaler_> {
public:
    struct MilSub final : IMILBitmapScaler_ {
        Scaler *outer;
        explicit MilSub(Scaler *o) : outer(o) {}
        HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI WIC_NOSP Release() override { return outer->Release(); }
        HRESULT WINAPI WIC_NOSP GetSize(UINT *pw, UINT *ph) override { return outer->GetSize(pw, ph); }
        HRESULT WINAPI WIC_NOSP GetPixelFormat(int *f) override
        {
            if (!f) return E_INVALIDARG;
            if (!__atomic_load_n(&outer->src, __ATOMIC_ACQUIRE)) {
                int z = 0;
                return wic_poke_val(f, z) ? WINCODEC_ERR_NOTINITIALIZED : E_INVALIDARG;
            }
            int v = wic_guid_to_mil_format(*outer->pf->guid);
            return wic_poke_val(f, v) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override { return outer->GetResolution(x, y); }
        HRESULT WINAPI WIC_NOSP CopyPalette(IWICPalette_ *p) override { return outer->CopyPalette(p); }
        HRESULT WINAPI CopyPixels(const WICRect *rc, UINT st, UINT sz, BYTE *buf) override { return outer->CopyPixels(rc, st, sz, buf); }
        HRESULT WINAPI WIC_NOSP unknown1(void **o) override { if (o) (void)wic_poke_null(o); return E_NOTIMPL; }
        HRESULT WINAPI Initialize(IMILBitmapSource_ *s, UINT nw, UINT nh, DWORD m) override
        {
            if (!tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
            SelfPin self_pin(static_cast<IWICBitmapScaler_ *>(outer));
            IWICBitmapSource_ *ws = nullptr;
            HRESULT hr;
            { GUID iid_src = IID_IWICBitmapSource; asm volatile("" : "+m"(iid_src)); tt::AppCall app; hr = s->QueryInterface(iid_src, (void **)&ws); }
            if (FAILED(hr) || !ws) return FAILED(hr) ? hr : E_NOINTERFACE;
            tt::UnwindUndo ws_undo(ws, [](void *p) { tt::com_release_safe((IWICBitmapSource_ *)p); });
            if (!tt_probe_com_iface(ws, 8, true)) { ws_undo.end(); tt::com_release_safe(ws); return E_INVALIDARG; }
            hr = outer->Initialize(ws, nw, nh, m);
            ws_undo.end();
            tt::com_release_safe(ws);
            return hr;
        }
    };
    MilSub mil{this};
    IWICBitmapSource_ *src = nullptr;
    UINT w = 0, h = 0; DWORD mode = 0;
    const wic_pf *pf = nullptr;
    wic_buf out; bool scaled = false; UINT ostride = 0;
    LONG own_refs_ = 1;
    bool initializing = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Scaler() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Scaler *>(p);
        if (!self || tt_unwind_ending) return;
        IWICBitmapSource_ *s = self->src;
        self->src = nullptr;
        delete self;
        if (s) tt::com_release_safe(s);
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        if (!wic_poke_null(o)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof(g))) return E_INVALIDARG;
        if (g == IID_IMILBitmapScaler || g == IID_IMILBitmapSource) {
            AddRef();
            void *iface = static_cast<IMILBitmapScaler_ *>(&mil);
            if (!wic_poke_val(o, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, o, { &IID_IWICBitmapScaler, &IID_IWICBitmapSource });
    }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *pw, UINT *ph) override { if (!__atomic_load_n(&src, __ATOMIC_ACQUIRE)) return WINCODEC_ERR_NOTINITIALIZED; return wic_poke_pair(pw, w, ph, h) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override
    {
        if (!f) return E_INVALIDARG;
        if (!__atomic_load_n(&src, __ATOMIC_ACQUIRE)) { GUID z = GUID_WICPixelFormatDontCare; return wic_poke_bytes(f, &z, sizeof(z)) ? S_OK : E_INVALIDARG; }
        return wic_poke_bytes(f, pf->guid, sizeof(*f)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override
    {
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        if (!x || !y || !tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapScaler_ *>(this));
        double lx = 0, ly = 0;
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetResolution(&lx, &ly); }
        if (SUCCEEDED(hr) && !wic_poke_pair(x, lx, y, ly)) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI WIC_NOSP CopyPalette(IWICPalette_ *p) override { if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG; IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_PALETTEUNAVAILABLE; SelfPin self_pin(static_cast<IWICBitmapScaler_ *>(this)); tt::AppCall app; return cur->CopyPalette(p); }
    /* channel layout of the formats that are filtered (others use nearest neighbour) */
    static bool layout(int id, int &elem, int &ch, int &alpha)
    {
        alpha = -1;
        switch (id) {
        case PFI_G8: elem = 1; ch = 1; return true;
        case PFI_BGR24: case PFI_RGB24: elem = 1; ch = 3; return true;
        case PFI_BGR32: case PFI_RGB32: case PFI_PBGRA: case PFI_PRGBA: case PFI_CMYK32: elem = 1; ch = 4; return true;
        case PFI_BGRA: case PFI_RGBA: elem = 1; ch = 4; alpha = 3; return true;
        case PFI_G16: elem = 2; ch = 1; return true;
        case PFI_RGB48: case PFI_BGR48: elem = 2; ch = 3; return true;
        case PFI_RGB64: case PFI_PRGBA64: case PFI_PBGRA64: elem = 2; ch = 4; return true;
        case PFI_RGBA64: case PFI_BGRA64: elem = 2; ch = 4; alpha = 3; return true;
        case PFI_GF32: elem = 4; ch = 1; return true;
        case PFI_RGB96F: elem = 4; ch = 3; return true;
        case PFI_RGB128F: case PFI_PRGBA128F: elem = 4; ch = 4; return true;
        case PFI_RGBA128F: elem = 4; ch = 4; alpha = 3; return true;
        }
        return false;
    }
    /* Windows scales straight-alpha 32bpp through 32bppPBGRA: colours are premultiplied (rounded) and divided
     * back (truncated), so a translucent pixel's colour changes even with nearest neighbour (Win11 26100) */
    static void unpremul_roundtrip(BYTE *d, UINT n)
    {
        for (UINT i = 0; i < n; i++, d += 4) {
            unsigned a = d[3];
            if (a == 255) continue;
            for (int c = 0; c < 3; c++) d[c] = a ? (BYTE)((d[c] * a + 127) / 255 * 255 / a) : 0;
        }
    }
    HRESULT scale_from(const SourceCache &sc, wic_buf &dst_out, UINT &dst_stride) const
    {
        uint64_t ostride64 = 0;
        size_t obytes = 0;
        if (!tt_dib_stride(w, pf->bpp, &ostride64) || ostride64 > 0xffffffffull || !wic_alloc_size(ostride64, h, 1, &obytes) || !tt::can_alloc_hw(obytes))
            return E_OUTOFMEMORY;
        dst_stride = (UINT)ostride64;
        int elem, ch, alpha;
        if (mode == WICBitmapInterpolationModeNearestNeighbor || !layout(pf->id, elem, ch, alpha)) {
            size_t xs_bytes = 0;
            wic_buf xs_buf;
            if (!wic_alloc_size(w, sizeof(UINT), 1, &xs_bytes) || !dst_out.alloc(obytes) || !xs_buf.alloc(xs_bytes)) return E_OUTOFMEMORY;
            UINT *xs = (UINT *)(void *)xs_buf.p;
            /* the last source pixel that starts inside the destination pixel: ceil((x + 1) * sw / w) - 1 (Win11 26100) */
            for (UINT x = 0; x < w; x++) xs[x] = (UINT)((((uint64_t)x + 1) * sc.w - 1) / w);
            for (UINT y = 0; y < h; y++) {
                UINT sy = (UINT)((((uint64_t)y + 1) * sc.h - 1) / h);
                const BYTE *s = sc.px.p + (size_t)sy * sc.stride; BYTE *d = dst_out.p + (size_t)y * dst_stride;
                if (pf->bpp == 32) for (UINT x = 0; x < w; x++) memcpy(d + 4 * x, s + 4 * xs[x], 4);
                else for (UINT x = 0; x < w; x++) copy_bits(s, xs[x], d, x, pf->bpp);
                if (pf->id == PFI_BGRA || pf->id == PFI_RGBA) unpremul_roundtrip(d, w);
            }
            return S_OK;
        }
        size_t hrow_bytes = 0, srow_bytes = 0, acc_bytes = 0;
        if (!wic_alloc_size(sc.h, w, (uint64_t)ch * sizeof(float), &hrow_bytes) ||
            !wic_alloc_size(sc.w, (uint64_t)ch, sizeof(float), &srow_bytes) ||
            !wic_alloc_size(w, (uint64_t)ch, sizeof(float), &acc_bytes))
            return E_OUTOFMEMORY;
        Taps tx, ty;
        if (!make_taps(sc.w, w, mode, tx) || !make_taps(sc.h, h, mode, ty)) return E_OUTOFMEMORY;
        wic_buf hrow_buf, srow_buf, acc_buf;
        if (!dst_out.alloc(obytes) || !hrow_buf.alloc(hrow_bytes) || !srow_buf.alloc(srow_bytes) || !acc_buf.alloc(acc_bytes)) return E_OUTOFMEMORY;
        float *hrow = (float *)(void *)hrow_buf.p, *srow = (float *)(void *)srow_buf.p, *acc = (float *)(void *)acc_buf.p;
        size_t acc_len = (size_t)w * ch;
        auto rd = [&](const BYTE *p, size_t i) -> float {
            return elem == 1 ? p[i] : elem == 2 ? (float)((const uint16_t *)(const void *)p)[i] : ((const float *)(const void *)p)[i];
        };
        /* horizontal pass for every source row into floats (alpha-weighted for straight alpha) */
        for (UINT y = 0; y < sc.h; y++) {
            const BYTE *s = sc.px.p + (size_t)y * sc.stride;
            for (UINT x = 0; x < sc.w; x++) {
                float a = alpha >= 0 ? rd(s, (size_t)x * ch + alpha) : 1;
                for (int c = 0; c < ch; c++) { float v = rd(s, (size_t)x * ch + c); srow[(size_t)x * ch + c] = (alpha >= 0 && c != alpha) ? v * a : v; }
            }
            float *o = &hrow[(size_t)y * w * ch];
            for (UINT x = 0; x < w; x++) {
                const float *wt = tx.w + tx.off[x]; int s0 = tx.start[x], n = tx.count[x];
                for (int c = 0; c < ch; c++) { float a0 = 0; for (int k = 0; k < n; k++) a0 += wt[k] * srow[(size_t)(s0 + k) * ch + c]; o[(size_t)x * ch + c] = a0; }
            }
        }
        float mx = elem == 1 ? 255.0f : elem == 2 ? 65535.0f : 0;
        for (UINT y = 0; y < h; y++) {
            int s0 = ty.start[y], n = ty.count[y]; const float *wt = ty.w + ty.off[y];
            std::fill(acc, acc + acc_len, 0.0f);
            for (int k = 0; k < n; k++) { const float *r = &hrow[(size_t)(s0 + k) * w * ch]; for (size_t i = 0; i < acc_len; i++) acc[i] += wt[k] * r[i]; }
            BYTE *d = dst_out.p + (size_t)y * dst_stride;
            for (UINT x = 0; x < w; x++) {
                float a = alpha >= 0 ? acc[(size_t)x * ch + alpha] : 1;
                for (int c = 0; c < ch; c++) {
                    float v = acc[(size_t)x * ch + c];
                    if (alpha >= 0 && c != alpha) v = a > 0 ? v / a : 0;
                    if (elem == 4) ((float *)(void *)d)[(size_t)x * ch + c] = v;
                    else {
                        v = std::clamp(v + 0.5f, 0.0f, mx);
                        if (elem == 1) d[(size_t)x * ch + c] = (BYTE)v; else ((uint16_t *)(void *)d)[(size_t)x * ch + c] = (uint16_t)v;
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapScaler_ *>(this));
        WICRect r;
        HRESULT hr = wic_check_rect(rc, w, h, pf->bpp, stride, size, buf, &r);
        if (hr != S_OK || !r.Width || !r.Height) return hr;
        bool ready = false;
        {
            tt::SysvScopedLock l(lock);
            ready = scaled;
        }
        if (ready) return wic_copy_rect(out.p, ostride, w, h, pf->bpp, &r, stride, size, buf);
        tt::Box<SourceCache> local_cache;
        if (!local_cache) return E_OUTOFMEMORY;
        if (FAILED(hr = local_cache->get(cur, pf))) return hr;
        wic_buf local_out;
        UINT local_stride = 0;
        if (FAILED(hr = scale_from(*local_cache, local_out, local_stride))) return hr;
        {
            tt::SysvScopedLock l(lock);
            if (!scaled) {
                std::swap(out.p, local_out.p);
                std::swap(out.n, local_out.n);
                ostride = local_stride;
                scaled = true;
            }
        }
        return wic_copy_rect(out.p, ostride, w, h, pf->bpp, &r, stride, size, buf);
    }
    HRESULT WINAPI Initialize(IWICBitmapSource_ *s, UINT nw, UINT nh, DWORD m) override
    {
        if (!tt_probe_com_iface(s, 8, true) || !nw || !nh || m > WICBitmapInterpolationModeHighQualityCubic) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapScaler_ *>(this));
        tt::UnwindUndo init_undo((void *)nullptr, [](void *x) {
            if (!x) return;
            auto *self = static_cast<Scaler *>(x);
            tt::PlainLock l(self->lock);
            self->initializing = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock);
            if (src || initializing) return WINCODEC_ERR_WRONGSTATE;
            initializing = true;
            init_undo.held(this);
        }
        auto fail = [&](HRESULT hr) { tt::SysvScopedLock l(lock); initializing = false; init_undo.end(); return hr; };
        GUID g; HRESULT hr;
        { tt::AppCall app; hr = s->GetPixelFormat(&g); }
        if (FAILED(hr)) return fail(hr);
        const wic_pf *p = wic_pf_find(g);
        if (!p || !p->bpp) return fail(WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT);
        tt::CallRefs refs;
        { tt::AppCall app; s->AddRef(); }
        refs.hold(s, [](void *q) { tt::com_release_safe(static_cast<IWICBitmapSource_ *>(q)); });
        {
            tt::SysvScopedLock l(lock);
            w = nw; h = nh; mode = m; pf = p;
            __atomic_store_n(&src, s, __ATOMIC_RELEASE);
            initializing = false;
            init_undo.end();
            refs.give(s);
        }
        return S_OK;
    }
};

/* ===================================================================== clipper */
class Clipper final : public tt::Com<Clipper, IWICBitmapClipper_> {
public:
    IWICBitmapSource_ *src = nullptr; WICRect clip = {};
    LONG own_refs_ = 1;
    bool initializing = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Clipper() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Clipper *>(p);
        if (!self || tt_unwind_ending) return;
        IWICBitmapSource_ *s = self->src;
        self->src = nullptr;
        delete self;
        if (s) tt::com_release_safe(s);
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICBitmapClipper, &IID_IWICBitmapSource }); }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *w, UINT *h) override
    {
        if (!w || !h) return E_INVALIDARG;
        if (!__atomic_load_n(&src, __ATOMIC_ACQUIRE)) return WINCODEC_ERR_NOTINITIALIZED;
        UINT cw = (UINT)clip.Width, ch = (UINT)clip.Height;
        return wic_poke_pair(w, cw, h, ch) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override
    {
        if (!f) return E_INVALIDARG;
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        if (!tt_mem_writable(f, sizeof(*f))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapClipper_ *>(this));
        GUID lg{};
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetPixelFormat(&lg); }
        if (SUCCEEDED(hr) && !wic_poke_bytes(f, &lg, sizeof(lg))) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override
    {
        if (!x || !y) return E_INVALIDARG;
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        if (!tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapClipper_ *>(this));
        double lx = 0, ly = 0;
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetResolution(&lx, &ly); }
        if (SUCCEEDED(hr) && !wic_poke_pair(x, lx, y, ly)) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI WIC_NOSP CopyPalette(IWICPalette_ *p) override { if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG; IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICBitmapClipper_ *>(this)); tt::AppCall app; return cur->CopyPalette(p); }
    HRESULT WINAPI WIC_NOSP CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapClipper_ *>(this));
        WICRect r = { 0, 0, clip.Width, clip.Height };
        if (rc && !tt_peek_copy(&r, rc, sizeof(r))) return E_INVALIDARG;
        if (r.X < 0 || r.Y < 0 || r.Width < 0 || r.Height < 0 ||
            (uint64_t)r.X + (uint64_t)r.Width > (uint64_t)clip.Width ||
            (uint64_t)r.Y + (uint64_t)r.Height > (uint64_t)clip.Height ||
            (uint64_t)r.X + (uint64_t)clip.X > (uint64_t)INT_MAX ||
            (uint64_t)r.Y + (uint64_t)clip.Y > (uint64_t)INT_MAX)
            return E_INVALIDARG;
        r.X += clip.X; r.Y += clip.Y;
        { tt::AppCall app; return cur->CopyPixels(&r, stride, size, buf); }
    }
    HRESULT WINAPI WIC_NOSP Initialize(IWICBitmapSource_ *s, const WICRect *rc) override
    {
        WICRect in_rc{};
        if (!tt_probe_com_iface(s, 8, true) || !rc || !tt_peek_copy(&in_rc, rc, sizeof(in_rc))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapClipper_ *>(this));
        tt::UnwindUndo init_undo((void *)nullptr, [](void *x) {
            if (!x) return;
            auto *self = static_cast<Clipper *>(x);
            tt::PlainLock l(self->lock);
            self->initializing = false;
        }, /*at_end=*/true);
        {
            tt::ScopedLock l(lock);
            if (src || initializing) return WINCODEC_ERR_WRONGSTATE;
            initializing = true;
            init_undo.held(this);
        }
        auto fail = [&](HRESULT hr) { tt::ScopedLock l(lock); initializing = false; init_undo.end(); return hr; };
        UINT w, h; HRESULT hr;
        { tt::AppCall app; hr = s->GetSize(&w, &h); }
        if (FAILED(hr)) return fail(hr);
        if (in_rc.X < 0 || in_rc.Y < 0 || in_rc.Width <= 0 || in_rc.Height <= 0 || (uint64_t)in_rc.X + in_rc.Width > w || (uint64_t)in_rc.Y + in_rc.Height > h) return fail(E_INVALIDARG);
        tt::CallRefs refs;
        { tt::AppCall app; s->AddRef(); }
        refs.hold(s, [](void *q) { tt::com_release_safe(static_cast<IWICBitmapSource_ *>(q)); });
        {
            tt::ScopedLock l(lock);
            clip = in_rc;
            __atomic_store_n(&src, s, __ATOMIC_RELEASE);
            initializing = false;
            init_undo.end();
            refs.give(s);
        }
        return S_OK;
    }
};

/* ===================================================================== flip/rotator */
enum { WICBitmapTransformRotate90 = 1, WICBitmapTransformRotate180 = 2, WICBitmapTransformRotate270 = 3,
       WICBitmapTransformFlipHorizontal = 8, WICBitmapTransformFlipVertical = 0x10 };
class FlipRotator final : public tt::Com<FlipRotator, IWICBitmapFlipRotator_> {
public:
    IWICBitmapSource_ *src = nullptr; DWORD opt = 0;
    const wic_pf *pf = nullptr; SourceCache cache;
    LONG own_refs_ = 1;
    bool initializing = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~FlipRotator() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FlipRotator *>(p);
        if (!self || tt_unwind_ending) return;
        IWICBitmapSource_ *s = self->src;
        self->src = nullptr;
        delete self;
        if (s) tt::com_release_safe(s);
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool swapped() const { return (opt & 3) == 1 || (opt & 3) == 3; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICBitmapFlipRotator, &IID_IWICBitmapSource }); }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *w, UINT *h) override
    {
        if (!w || !h || !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_INVALIDARG;
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this));
        UINT lw = 0, lh = 0;
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetSize(&lw, &lh); }
        if (SUCCEEDED(hr)) {
            if (swapped()) std::swap(lw, lh);
            if (!wic_poke_pair(w, lw, h, lh)) return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(*f))) return E_INVALIDARG;
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this));
        GUID lg{};
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetPixelFormat(&lg); }
        if (SUCCEEDED(hr) && !wic_poke_bytes(f, &lg, sizeof(lg))) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override
    {
        if (!x || !y || !tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_INVALIDARG;
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this));
        double lx = 0, ly = 0;
        HRESULT hr;
        { tt::AppCall app; hr = cur->GetResolution(&lx, &ly); }
        if (SUCCEEDED(hr)) {
            if (swapped()) std::swap(lx, ly);
            if (!wic_poke_pair(x, lx, y, ly)) return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI WIC_NOSP CopyPalette(IWICPalette_ *p) override { if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG; IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this)); tt::AppCall app; return cur->CopyPalette(p); }
    HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        IWICBitmapSource_ *cur = __atomic_load_n(&src, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this));
        UINT ow, oh; HRESULT hr = GetSize(&ow, &oh);
        if (FAILED(hr)) return hr;
        WICRect r;
        if ((hr = wic_check_rect(rc, ow, oh, pf->bpp, stride, size, buf, &r)) != S_OK || !r.Width || !r.Height) return hr;
        bool need = false;
        {
            tt::SysvScopedLock l(lock);
            need = !cache.done;
        }
        if (need) {
            tt::Box<SourceCache> local;
            if (!local) return E_OUTOFMEMORY;
            if (FAILED(hr = local->get(cur, pf))) return hr;
            tt::SysvScopedLock l(lock);
            if (!cache.done) cache.adopt(*local);
        }
        bool ready = false;
        {
            tt::SysvScopedLock l(lock);
            ready = cache.done;
        }
        if (!ready) return E_FAIL;
        int rot = opt & 3; bool fh = opt & WICBitmapTransformFlipHorizontal, fv = opt & WICBitmapTransformFlipVertical;
        UINT sw = cache.w, sh = cache.h;
        if (swapped() ? (sh != ow || sw != oh) : (sw != ow || sh != oh)) return E_INVALIDARG;
        UINT rb = wic_row_bytes(pf->bpp, r.Width);
        uint64_t dspan = (uint64_t)stride * (uint64_t)(r.Height - 1) + rb;
        if (dspan > SIZE_MAX || !tt_mem_writable(buf, (size_t)dspan)) return E_INVALIDARG;
        BYTE stack_row[4096];
        wic_buf dyn_row;
        BYTE *d = stack_row;
        if (rb > sizeof(stack_row)) {
            if (!dyn_row.alloc(rb)) return E_OUTOFMEMORY;
            d = dyn_row.p;
        }
        for (INT y = 0; y < r.Height; y++) {
            if (pf->bpp < 8) memset(d, 0, rb);
            for (INT x = 0; x < r.Width; x++) {
                int ox = r.X + x, oy = r.Y + y;
                int sx, sy;
                switch (rot) {
                case 1: sx = oy; sy = (int)sh - 1 - ox; break;
                case 2: sx = (int)sw - 1 - ox; sy = (int)sh - 1 - oy; break;
                case 3: sx = (int)sw - 1 - oy; sy = ox; break;
                default: sx = ox; sy = oy;
                }
                if (fh) sx = (int)sw - 1 - sx;
                if (fv) sy = (int)sh - 1 - sy;
                copy_bits(cache.px.p + (size_t)sy * cache.stride, (UINT)sx, d, (UINT)x, pf->bpp);
            }
            if (!tt_poke_copy(buf + (size_t)y * stride, d, rb)) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Initialize(IWICBitmapSource_ *s, DWORD o) override
    {
        if (!tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapFlipRotator_ *>(this));
        tt::UnwindUndo init_undo((void *)nullptr, [](void *x) {
            if (!x) return;
            auto *self = static_cast<FlipRotator *>(x);
            tt::PlainLock l(self->lock);
            self->initializing = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock);
            if (src || initializing) return WINCODEC_ERR_WRONGSTATE;
            initializing = true;
            init_undo.held(this);
        }
        auto fail = [&](HRESULT hr) { tt::SysvScopedLock l(lock); initializing = false; init_undo.end(); return hr; };
        GUID g; HRESULT hr;
        { tt::AppCall app; hr = s->GetPixelFormat(&g); }
        if (FAILED(hr)) return fail(hr);
        const wic_pf *p = wic_pf_find(g);
        if (!p || !p->bpp) return fail(WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT);
        tt::CallRefs refs;
        { tt::AppCall app; s->AddRef(); }
        refs.hold(s, [](void *q) { tt::com_release_safe(static_cast<IWICBitmapSource_ *>(q)); });
        {
            tt::SysvScopedLock l(lock);
            opt = o; pf = p;
            __atomic_store_n(&src, s, __ATOMIC_RELEASE);
            initializing = false;
            init_undo.end();
            refs.give(s);
        }
        return S_OK;
    }
};

/* ===================================================================== colour context / transform */
class ColorContext final : public tt::Com<ColorContext, IWICColorContext_> {
public:
    DWORD type = 0; wic_buf profile; UINT exif = 0;
    HRESULT set_profile_fallible(const BYTE *src, size_t n, bool guest = false)
    {
        if (!n) { free(profile.p); profile.p = nullptr; profile.n = 0; return S_OK; }
        BYTE *q = (BYTE *)malloc(n);
        if (!q) return E_OUTOFMEMORY;
        if (guest) {
            if (!tt_peek_copy(q, src, n)) { free(q); return E_INVALIDARG; }
        } else {
            memcpy(q, src, n);
        }
        free(profile.p);
        profile.p = q; profile.n = n;
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICColorContext }); }
    HRESULT WINAPI InitializeFromFilename(const WCHAR *name) override
    {
        if (!name) return E_INVALIDARG;
        if (type == 2) return WINCODEC_ERR_WRONGSTATE;
        IWICStream_ *s = nullptr;
        HRESULT hr = wic_create_stream(&s);
        if (FAILED(hr)) return hr;
        hr = s->InitializeFromFilename(name, 0x80000000);
        std::shared_ptr<wic_bytes> b;
        if (SUCCEEDED(hr)) hr = wic_stream_bytes(s, b);
        s->Release();
        if (FAILED(hr)) return hr;
        hr = set_profile_fallible(b->p, b->n);
        if (FAILED(hr)) return hr;
        type = 1;
        return S_OK;
    }
    HRESULT WINAPI InitializeFromMemory(const BYTE *d, UINT n) override
    {
        if (!d || (n && !tt_mem_readable(d, n))) return E_INVALIDARG;   /* as InitializeCustom: no copy of a size it does not have */
        if (type == 2) return WINCODEC_ERR_WRONGSTATE;
        HRESULT hr = set_profile_fallible(d, n, true);
        if (FAILED(hr)) return hr;
        type = 1;
        return S_OK;
    }
    HRESULT WINAPI InitializeFromExifColorSpace(UINT v) override
    {
        if (type == 1) return WINCODEC_ERR_WRONGSTATE;
        exif = v; type = 2;
        return S_OK;
    }
    HRESULT WINAPI WIC_NOSP GetType(DWORD *t) override { return wic_poke_val(t, type) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI WIC_NOSP GetProfileBytes(UINT n, BYTE *buf, UINT *actual) override
    {
        if (type != 1) return WINCODEC_ERR_NOTINITIALIZED;
        UINT act = (UINT)profile.n;
        UINT old_act = 0;
        if (!actual || !tt_peek_copy(&old_act, actual, sizeof(old_act)) || !wic_poke_val(actual, act))
            return E_INVALIDARG;
        if (buf) {
            if (n < profile.n) return WINCODEC_ERR_INSUFFICIENTBUFFER;
            if (profile.n && !wic_poke_bytes(buf, profile.p, profile.n)) {
                (void)wic_poke_val(actual, old_act);
                return E_INVALIDARG;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI WIC_NOSP GetExifColorSpace(UINT *v) override { UINT val = type == 2 ? exif : 0xffffffffu; return wic_poke_val(v, val) ? S_OK : E_INVALIDARG; }
};

class ColorTransform final : public tt::Com<ColorTransform, IWICColorTransform_> {
public:
    IWICFormatConverter_ *conv = nullptr;
    LONG own_refs_ = 1;
    bool initializing = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~ColorTransform() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ColorTransform *>(p);
        if (!self || tt_unwind_ending) return;
        IWICFormatConverter_ *c = self->conv;
        self->conv = nullptr;
        delete self;
        if (c) tt::com_release_safe(c);
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICColorTransform, &IID_IWICBitmapSource }); }
    HRESULT WINAPI WIC_NOSP GetSize(UINT *w, UINT *h) override { IWICFormatConverter_ *cur = __atomic_load_n(&conv, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICColorTransform_ *>(this)); return cur->GetSize(w, h); }
    HRESULT WINAPI WIC_NOSP GetPixelFormat(GUID *f) override { IWICFormatConverter_ *cur = __atomic_load_n(&conv, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICColorTransform_ *>(this)); return cur->GetPixelFormat(f); }
    HRESULT WINAPI WIC_NOSP GetResolution(double *x, double *y) override { IWICFormatConverter_ *cur = __atomic_load_n(&conv, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICColorTransform_ *>(this)); return cur->GetResolution(x, y); }
    HRESULT WINAPI WIC_NOSP CopyPalette(IWICPalette_ *p) override { IWICFormatConverter_ *cur = __atomic_load_n(&conv, __ATOMIC_ACQUIRE); if (!cur) return WINCODEC_ERR_NOTINITIALIZED; SelfPin self_pin(static_cast<IWICColorTransform_ *>(this)); return cur->CopyPalette(p); }
    HRESULT WINAPI WIC_NOSP CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        IWICFormatConverter_ *cur = __atomic_load_n(&conv, __ATOMIC_ACQUIRE);
        if (!cur) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICColorTransform_ *>(this));
        return cur->CopyPixels(rc, stride, size, buf);
    }
    /* no colour management: the profiles are accepted and the pixels converted to the requested format */
    HRESULT WINAPI Initialize(IWICBitmapSource_ *s, IWICColorContext_ *from, IWICColorContext_ *to, const GUID *fmt) override
    {
        GUID dst_fmt{};
        if (!tt_probe_com_iface(s, 8, true) || !tt_probe_com_iface(from, 3, true) || !tt_probe_com_iface(to, 3, true) || !fmt || !tt_peek_copy(&dst_fmt, fmt, sizeof(dst_fmt))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICColorTransform_ *>(this));
        tt::UnwindUndo init_undo((void *)nullptr, [](void *x) {
            if (!x) return;
            auto *self = static_cast<ColorTransform *>(x);
            tt::PlainLock l(self->lock);
            self->initializing = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock);
            if (conv || initializing) return WINCODEC_ERR_WRONGSTATE;
            initializing = true;
            init_undo.held(this);
        }
        auto fail = [&](HRESULT hr) { tt::SysvScopedLock l(lock); initializing = false; init_undo.end(); return hr; };
        IWICFormatConverter_ *c = nullptr;
        HRESULT hr = wic_create_converter(&c);
        if (FAILED(hr) || !c) return fail(FAILED(hr) ? hr : E_OUTOFMEMORY);
        tt::UnwindUndo c_undo(c, [](void *x) { if (x && !tt_unwind_ending) static_cast<IWICFormatConverter_ *>(x)->Release(); });
        hr = c->Initialize(s, &dst_fmt, 0, nullptr, 0, WICBitmapPaletteTypeMedianCut);
        if (FAILED(hr)) { c_undo.end(); c->Release(); return fail(hr); }
        {
            tt::SysvScopedLock l(lock);
            __atomic_store_n(&conv, c, __ATOMIC_RELEASE);
            initializing = false;
            init_undo.end();
            c_undo.end();
        }
        return S_OK;
    }
};

class EnumUnknown final : public tt::Com<EnumUnknown, IEnumUnknown_> {
    LONG own_refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EnumUnknown *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->items.empty()) {
            tt::IUnknown *u = self->items.back();
            self->items.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (u) tt::com_release_safe(u);
        }
        retry.end();
        delete self;
    }
public:
    std::vector<tt::IUnknown *> items; size_t pos = 0;
    ~EnumUnknown() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IEnumUnknown_ }); }
    HRESULT WINAPI WIC_NOSP Next(ULONG n, tt::IUnknown **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_INVALIDARG;
        if (n && !tt_probe_write_array(out, n, sizeof(*out))) return E_INVALIDARG;
        size_t saved = pos;
        size_t avail = saved < items.size() ? items.size() - saved : 0;
        ULONG take = (ULONG)((size_t)n < avail ? (size_t)n : avail);
        tt::IUnknown *const *base = items.data() + saved;
        for (ULONG k = 0; k < take; k++) base[k]->AddRef();
        size_t copy_bytes = (size_t)take * sizeof(*out);
        bool ok = !fetched || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), take);
        bool attempted_out = false;
        if (ok && take) {
            attempted_out = true;
            ok = tt_poke_copy(out, base, copy_bytes);
        }
        if (!ok) {
            if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u);
            if (attempted_out) tt_poke_zero_rollback(out, copy_bytes);
            for (ULONG j = 0; j < take; j++) base[j]->Release();
            return E_INVALIDARG;
        }
        pos = saved + take;
        return take == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        size_t sz = items.size();
        if (pos > sz) pos = sz;
        size_t rem = sz - pos;
        bool ok = (size_t)n <= rem;
        pos += ok ? (size_t)n : rem;
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumUnknown_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        EnumUnknown *e = new (std::nothrow) EnumUnknown();
        if (!e) return E_OUTOFMEMORY;
        if (!items.empty() && !tt::try_vec_grow(e->items, items.size())) { e->Release(); return E_OUTOFMEMORY; }
        for (auto *u : items) { u->AddRef(); e->items.push_back(u); }
        e->pos = pos;
        IEnumUnknown_ *iface = e;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};
}

HRESULT wic_create_color_context(IWICColorContext_ **out)
{
    if (!out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    ColorContext *c = new (std::nothrow) ColorContext();
    if (!c) return E_OUTOFMEMORY;
    IWICColorContext_ *iface = c;
    if (!wic_poke_val(out, iface)) { c->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT wic_create_color_transformer(IWICColorTransform_ **out)
{
    if (!out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    ColorTransform *t = new (std::nothrow) ColorTransform();
    if (!t) return E_OUTOFMEMORY;
    IWICColorTransform_ *iface = t;
    if (!wic_poke_val(out, iface)) { t->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT wic_create_enum_unknown(std::vector<tt::IUnknown *> items, IEnumUnknown_ **out)
{
    if (!tt_probe_out_ptr((void **)out)) {
        for (auto *u : items) if (u) u->Release();
        return E_INVALIDARG;
    }
    EnumUnknown *e = new (std::nothrow) EnumUnknown();
    if (!e) {
        for (auto *u : items) if (u) u->Release();
        return E_OUTOFMEMORY;
    }
    e->items = std::move(items);
    IEnumUnknown_ *iface = e;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) {
        e->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ===================================================================== GDI interop */
namespace {
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct BMIH_ { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };
struct BMI_ { BMIH_ h; DWORD colors[256]; };
struct DIBSECTION_ { BITMAP_ dsBm; BMIH_ dsBmih; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset; };
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; };
typedef int (WINAPI *getobject_fn)(HANDLE, int, void *);
typedef int (WINAPI *getdibits_fn)(HDC, HANDLE, UINT, UINT, void *, BMI_ *, UINT);
typedef UINT (WINAPI *getpalentries_fn)(HANDLE, UINT, UINT, void *);
typedef HDC (WINAPI *ccdc_fn)(HDC);
typedef BOOL (WINAPI *deldc_fn)(HDC);
typedef BOOL (WINAPI *geticoninfo_fn)(HICON, ICONINFO_ *);
typedef BOOL (WINAPI *delobj_fn)(HANDLE);
#define GDI_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

/* the pixels of an HBITMAP top-down at `bpp` (with its colour table for <= 8 bpp) */
HRESULT hbitmap_bits(HANDLE hbm, int bpp, wic_buf &px, UINT &w, UINT &h, UINT &stride_out, std::vector<WICColor> *pal)
{
    BITMAP_ bm;
    if (!GDI_API("gdi32", "GetObjectW", getobject_fn)(hbm, sizeof bm, &bm)) return (HRESULT)0x88982f94u;
    if (bm.bmWidth <= 0 || bm.bmHeight == 0 || bm.bmHeight == INT_MIN) return E_INVALIDARG;
    w = (UINT)bm.bmWidth;
    h = (UINT)(bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight);
    uint64_t stride64 = 0;
    size_t bytes = 0;
    if (!tt_dib_stride(w, bpp, &stride64) || stride64 > 0xffffffffull || !wic_alloc_size(stride64, h, 1, &bytes) || !tt::can_alloc_hw(bytes)) return E_OUTOFMEMORY;
    if (!px.alloc(bytes)) return E_OUTOFMEMORY;
    stride_out = (UINT)stride64;
    BMI_ bi; memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BMIH_); bi.h.biWidth = (LONG)w; bi.h.biHeight = -(LONG)h; bi.h.biPlanes = 1; bi.h.biBitCount = (WORD)bpp;
    if (bpp <= 8) {
        DIBSECTION_ ds; memset(&ds, 0, sizeof ds);
        if (GDI_API("gdi32", "GetObjectW", getobject_fn)(hbm, sizeof ds, &ds) == (int)sizeof(ds) &&
            ds.dsBm.bmBits && ds.dsBm.bmBitsPixel == bpp && ds.dsBm.bmWidthBytes > 0) {
            const BYTE *src_bits = (const BYTE *)ds.dsBm.bmBits;
            UINT sstride = (UINT)ds.dsBm.bmWidthBytes;
            UINT rb = std::min<UINT>(sstride, stride_out);
            bool top_down = ds.dsBmih.biHeight < 0;
            for (UINT y = 0; y < h; y++) {
                UINT sy = top_down ? y : (h - 1 - y);
                memcpy(px.p + (size_t)y * stride_out, src_bits + (size_t)sy * sstride, rb);
            }
            if (pal) {
                HDC dc = GDI_API("gdi32", "CreateCompatibleDC", ccdc_fn)(nullptr);
                GDI_API("gdi32", "GetDIBits", getdibits_fn)(dc, hbm, 0, 0, nullptr, &bi, 0);
                GDI_API("gdi32", "DeleteDC", deldc_fn)(dc);
                pal->clear();
                UINT n = bi.h.biClrUsed ? bi.h.biClrUsed : 1u << bpp;
                for (UINT i = 0; i < n && i < 256; i++) pal->push_back(bi.colors[i] | 0xff000000u);
            }
            return S_OK;
        }
    }
    HDC dc = GDI_API("gdi32", "CreateCompatibleDC", ccdc_fn)(nullptr);
    int lines = GDI_API("gdi32", "GetDIBits", getdibits_fn)(dc, hbm, 0, h, px.p, &bi, 0 /* DIB_RGB_COLORS */);
    GDI_API("gdi32", "DeleteDC", deldc_fn)(dc);
    if (lines <= 0) return E_INVALIDARG;
    if (pal && bpp <= 8) {
        pal->clear();
        UINT n = bi.h.biClrUsed ? bi.h.biClrUsed : 1u << bpp;
        for (UINT i = 0; i < n && i < 256; i++) pal->push_back(bi.colors[i] | 0xff000000u);
    }
    return S_OK;
}
}


/* ===================================================================== factory */

extern HRESULT wic_create_query_writer_for_format(const GUID *fmt, const GUID *vendor, IWICMetadataQueryWriter_ **w);
extern HRESULT wic_create_query_writer_from_reader(IWICMetadataQueryReader_ *r, const GUID *vendor, IWICMetadataQueryWriter_ **w);
extern HRESULT wic_map_schema_to_name(const GUID *fmt, const WCHAR *schema, UINT cch, WCHAR *name, UINT *actual);

namespace {
typedef BOOL (WINAPI *readfile_fn)(HANDLE, void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *setfp_fn)(HANDLE, int64_t, int64_t *, DWORD);
typedef BOOL (WINAPI *getfs_fn)(HANDLE, int64_t *);

/* ===================================================================== IWICImageEncoder (Direct2D bridge) */

} /* close enclosing anonymous namespace before external-linkage COM interface */

namespace tt_wic_imgenc {

TT_GUID(IID_IWICImageEncoder_, 0x04c75bf8, 0x3ce1, 0x473b, 0xac, 0xc5, 0x3c, 0xc4, 0xf5, 0xe9, 0x49, 0x99);
TT_GUID(IID_ID2D1Device_W,     0x47dd575d, 0xac05, 0x4cdd, 0x80, 0x49, 0x9b, 0x02, 0xcd, 0x16, 0xf4, 0x4c);
TT_GUID(IID_ID2D1Bitmap_W,     0xa2296057, 0xea42, 0x4099, 0x98, 0x3b, 0x53, 0x9f, 0xb6, 0x50, 0x54, 0x26);
TT_GUID(IID_ID2D1Bitmap1_W,    0xa898a84c, 0x3873, 0x4588, 0xb0, 0x8b, 0xeb, 0xbf, 0x97, 0x8d, 0xf0, 0x41);

struct D2D_PF_W { UINT32 format; UINT32 alphaMode; };
struct D2D_SIZE_U_W { UINT32 width, height; };
struct D2D_POINT_2F_W { float x, y; };
struct D2D_RECT_F_W { float left, top, right, bottom; };
struct D2D_COLOR_F_W { float r, g, b, a; };
struct D2D_MAPPED_W { UINT32 pitch; BYTE *bits; };
struct D2D_BP1_W { D2D_PF_W pixelFormat; float dpiX, dpiY; UINT32 bitmapOptions; tt::IUnknown *colorContext; };
struct WICImageParameters_ {
    D2D_PF_W PixelFormat;
    float    DpiX;
    float    DpiY;
    float    Top;
    float    Left;
    UINT32   PixelWidth;
    UINT32   PixelHeight;
};
static_assert(sizeof(WICImageParameters_) == 32, "WICImageParameters ABI");
static_assert(sizeof(D2D_BP1_W) == (TT_64 ? 32 : 24), "D2D1_BITMAP_PROPERTIES1 ABI");

struct IWICImageEncoder_ : tt::IUnknown {
    virtual HRESULT WINAPI WriteFrame(tt::IUnknown *image, IWICBitmapFrameEncode_ *frame, const WICImageParameters_ *params) = 0;
    virtual HRESULT WINAPI WriteFrameThumbnail(tt::IUnknown *image, IWICBitmapFrameEncode_ *frame, const WICImageParameters_ *params) = 0;
    virtual HRESULT WINAPI WriteThumbnail(tt::IUnknown *image, IWICBitmapEncoder_ *enc, const WICImageParameters_ *params) = 0;
};

static inline void *d2d_slot(tt::IUnknown *obj, size_t idx, bool check_iunk = true)
{
    void *fn = nullptr;
    return tt_peek_com_slot(obj, idx, &fn, check_iunk) ? fn : nullptr;
}

static const wic_pf *d2d_pf_to_wic(UINT32 dxgi_fmt, UINT32 alpha_mode)
{
    bool ignore = (alpha_mode == 3);
    bool straight = (alpha_mode == 2);
    switch (dxgi_fmt) {
    case 87: /* DXGI_FORMAT_B8G8R8A8_UNORM */
    case 91: /* DXGI_FORMAT_B8G8R8A8_UNORM_SRGB */
        return wic_pf_by_id(ignore ? PFI_BGR32 : (straight ? PFI_BGRA : PFI_PBGRA));
    case 88: /* DXGI_FORMAT_B8G8R8X8_UNORM */
        return wic_pf_by_id(PFI_BGR32);
    case 28: /* DXGI_FORMAT_R8G8B8A8_UNORM */
    case 29: /* DXGI_FORMAT_R8G8B8A8_UNORM_SRGB */
        return wic_pf_by_id(ignore ? PFI_RGB32 : (straight ? PFI_RGBA : PFI_PRGBA));
    case 10: /* DXGI_FORMAT_R16G16B16A16_FLOAT */
        return wic_pf_by_id(straight ? PFI_RGBA64H : PFI_PRGBA64H);
    case 2:  /* DXGI_FORMAT_R32G32B32A32_FLOAT */
        return wic_pf_by_id(straight ? PFI_RGBA128F : PFI_PRGBA128F);
    case 65: /* DXGI_FORMAT_A8_UNORM */
        return wic_pf_by_id(PFI_A8);
    default:
        return nullptr;
    }
}

static void release_com_safe(void *p)
{
    tt::com_release_safe(static_cast<tt::IUnknown *>(p));
}

} /* namespace tt_wic_imgenc */

namespace {
class WicImageEncoder final : public tt::Com<WicImageEncoder, tt_wic_imgenc::IWICImageEncoder_> {
    IWICImagingFactory_ *fac_;
    tt::IUnknown        *d2d_dev_;

    HRESULT render_to_wic(tt::IUnknown *image, const tt_wic_imgenc::WICImageParameters_ *params,
                          IWICBitmap_ **out_bmp, const wic_pf **out_pf, UINT *out_w, UINT *out_h,
                          double *out_dpix, double *out_dpiy)
    {
        using namespace tt_wic_imgenc;
        *out_bmp = nullptr;
        if (!image || !tt_probe_com_iface(image, 4, true)) return E_INVALIDARG;

        WICImageParameters_ p = {};
        if (params) {
            if (!tt_peek_copy(&p, params, sizeof(p))) return E_INVALIDARG;
            if (p.DpiX < 0.0f || p.DpiY < 0.0f || !isfinite(p.DpiX) || !isfinite(p.DpiY) ||
                !isfinite(p.Left) || !isfinite(p.Top))
                return E_INVALIDARG;
        }
        D2D_PF_W dpf = { 87u /* B8G8R8A8_UNORM */, 1u /* PREMULTIPLIED */ };
        if (params && p.PixelFormat.format != 0) {
            dpf.format = p.PixelFormat.format;
            dpf.alphaMode = p.PixelFormat.alphaMode ? p.PixelFormat.alphaMode : (dpf.format == 88u ? 3u : 1u);
        } else if (params && p.PixelFormat.alphaMode != 0) {
            dpf.alphaMode = p.PixelFormat.alphaMode;
        }
        const wic_pf *wpf = d2d_pf_to_wic(dpf.format, dpf.alphaMode);
        if (!wpf) return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;

        float dpix = (params && p.DpiX > 0.0f) ? p.DpiX : 96.0f;
        float dpiy = (params && p.DpiY > 0.0f) ? p.DpiY : 96.0f;

        typedef HRESULT (WINAPI *qi_t)(tt::IUnknown *, const GUID &, void **);
        auto fn_dev_qi = (qi_t)d2d_slot(d2d_dev_, 0);
        if (!fn_dev_qi) return E_FAIL;
        tt::IUnknown *real_dev = nullptr;
        {
            GUID iid_dev = IID_ID2D1Device_W;
            asm volatile("" : "+m"(iid_dev));
            HRESULT qhr;
            { tt::AppCall app; qhr = fn_dev_qi(d2d_dev_, iid_dev, (void **)&real_dev); }
            if (FAILED(qhr) || !real_dev) return FAILED(qhr) ? qhr : E_NOINTERFACE;
        }
        tt::UnwindUndo dev_guard(real_dev, release_com_safe);
        typedef HRESULT (WINAPI *create_dc_t)(tt::IUnknown *, UINT32, tt::IUnknown **);
        auto fn_create_dc = (create_dc_t)d2d_slot(real_dev, 4);
        if (!fn_create_dc) {
            dev_guard.end();
            release_com_safe(real_dev);
            return E_FAIL;
        }
        tt::IUnknown *dc = nullptr;
        {
            HRESULT hr;
            { tt::AppCall app; hr = fn_create_dc(real_dev, 0, &dc); }
            dev_guard.end();
            release_com_safe(real_dev);
            if (FAILED(hr) || !dc) return FAILED(hr) ? hr : E_FAIL;
        }
        tt::UnwindUndo dc_guard(dc, release_com_safe);
        typedef void (WINAPI *clear_t)(tt::IUnknown *, const D2D_COLOR_F_W *);
        typedef void (WINAPI *begin_draw_t)(tt::IUnknown *);
        typedef HRESULT (WINAPI *end_draw_t)(tt::IUnknown *, uint64_t *, uint64_t *);
        typedef void (WINAPI *set_dpi_t)(tt::IUnknown *, float, float);
        typedef HRESULT (WINAPI *create_bmp1_t)(tt::IUnknown *, D2D_SIZE_U_W, const void *, UINT32, const D2D_BP1_W *, tt::IUnknown **);
        typedef HRESULT (WINAPI *get_bounds_t)(tt::IUnknown *, tt::IUnknown *, D2D_RECT_F_W *);
        typedef void (WINAPI *set_target_t)(tt::IUnknown *, tt::IUnknown *);
        typedef void (WINAPI *draw_img_t)(tt::IUnknown *, tt::IUnknown *, const D2D_POINT_2F_W *, const D2D_RECT_F_W *, UINT32, UINT32);
        auto fn_clear       = (clear_t)d2d_slot(dc, 47);
        auto fn_begin_draw  = (begin_draw_t)d2d_slot(dc, 48, false);
        auto fn_end_draw    = (end_draw_t)d2d_slot(dc, 49, false);
        auto fn_set_dpi     = (set_dpi_t)d2d_slot(dc, 51, false);
        auto fn_create_bmp1 = (create_bmp1_t)d2d_slot(dc, 57, false);
        auto fn_get_bounds  = (get_bounds_t)d2d_slot(dc, 70, false);
        auto fn_set_target  = (set_target_t)d2d_slot(dc, 74, false);
        auto fn_draw_img    = (draw_img_t)d2d_slot(dc, 83, false);
        if (!fn_clear || !fn_begin_draw || !fn_end_draw || !fn_set_dpi ||
            !fn_create_bmp1 || !fn_get_bounds || !fn_set_target || !fn_draw_img) {
            dc_guard.end();
            release_com_safe(dc);
            return E_FAIL;
        }

        float left = params ? p.Left : 0.0f;
        float top = params ? p.Top : 0.0f;
        UINT32 w = params ? p.PixelWidth : 0;
        UINT32 h = params ? p.PixelHeight : 0;
        if (w == 0 || h == 0) {
            D2D_RECT_F_W bounds = {};
            HRESULT bhr;
            { tt::AppCall app; bhr = fn_get_bounds(dc, image, &bounds); }
            if (SUCCEEDED(bhr) && isfinite(bounds.left) && isfinite(bounds.top) &&
                isfinite(bounds.right) && isfinite(bounds.bottom) &&
                bounds.right > bounds.left && bounds.bottom > bounds.top) {
                if (!params) { left = bounds.left; top = bounds.top; }
                double rw = ceil((double)(bounds.right - bounds.left) * (double)dpix / 96.0);
                double rh = ceil((double)(bounds.bottom - bounds.top) * (double)dpiy / 96.0);
                if (rw >= 1.0 && rw <= (double)UINT32_MAX && rh >= 1.0 && rh <= (double)UINT32_MAX) {
                    if (w == 0) w = (UINT32)rw;
                    if (h == 0) h = (UINT32)rh;
                }
            }
            if (w == 0 || h == 0) {
                GUID iid_bmp = IID_ID2D1Bitmap_W;
                asm volatile("" : "+m"(iid_bmp));
                tt::IUnknown *bmp = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                if (auto fn_img_qi = (qi_t)d2d_slot(image, 0)) {
                    tt::AppCall app;
                    qhr = fn_img_qi(image, iid_bmp, (void **)&bmp);
                }
                if (SUCCEEDED(qhr) && bmp) {
                    tt::UnwindUndo bg(bmp, release_com_safe);
                    typedef D2D_SIZE_U_W *(WINAPI *get_px_t)(tt::IUnknown *, D2D_SIZE_U_W *);
                    if (auto fn_get_px = (get_px_t)d2d_slot(bmp, 5)) {
                        D2D_SIZE_U_W sz = {};
                        { tt::AppCall app; fn_get_px(bmp, &sz); }
                        if (w == 0) w = sz.width;
                        if (h == 0) h = sz.height;
                    }
                    bg.end();
                    release_com_safe(bmp);
                }
            }
        }
        if (w == 0 || h == 0) {
            dc_guard.end();
            release_com_safe(dc);
            return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
        }

        size_t stride_sz = 0, total_sz = 0;
        if (!wic_alloc_size(w, wpf->bpp / 8u, 1, &stride_sz) || !wic_alloc_size(h, stride_sz, 1, &total_sz)) {
            dc_guard.end();
            release_com_safe(dc);
            return WIC_E_OVERFLOW;
        }

        /* Create TARGET bitmap, draw image, copy to CPU_READ staging bitmap, map & read back */
        D2D_SIZE_U_W sz = { w, h };
        D2D_BP1_W rt_bp = { dpf, dpix, dpiy, 0x1u /* D2D1_BITMAP_OPTIONS_TARGET */, nullptr };
        tt::IUnknown *rt_bmp = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = fn_create_bmp1(dc, sz, nullptr, 0, &rt_bp, &rt_bmp); }
        if (FAILED(hr) || !rt_bmp) {
            dc_guard.end();
            release_com_safe(dc);
            return FAILED(hr) ? hr : E_FAIL;
        }
        tt::UnwindUndo rt_guard(rt_bmp, release_com_safe);

        {
            D2D_COLOR_F_W transparent = { 0.0f, 0.0f, 0.0f, 0.0f };
            D2D_POINT_2F_W off = { -left, -top };
            tt::AppCall app;
            fn_set_target(dc, rt_bmp);
            fn_set_dpi(dc, dpix, dpiy);
            fn_begin_draw(dc);
            fn_clear(dc, &transparent);
            fn_draw_img(dc, image, &off, nullptr, 1u /* LINEAR */, 0u /* SOURCE_OVER */);
            hr = fn_end_draw(dc, nullptr, nullptr);
            fn_set_target(dc, nullptr);
        }
        if (FAILED(hr)) {
            rt_guard.end(); release_com_safe(rt_bmp);
            dc_guard.end(); release_com_safe(dc);
            return hr;
        }

        D2D_BP1_W cpu_bp = { dpf, dpix, dpiy, 0x6u /* CANNOT_DRAW | CPU_READ */, nullptr };
        tt::IUnknown *cpu_bmp = nullptr;
        { tt::AppCall app; hr = fn_create_bmp1(dc, sz, nullptr, 0, &cpu_bp, &cpu_bmp); }
        if (FAILED(hr) || !cpu_bmp) {
            rt_guard.end(); release_com_safe(rt_bmp);
            dc_guard.end(); release_com_safe(dc);
            return FAILED(hr) ? hr : E_FAIL;
        }
        tt::UnwindUndo cpu_guard(cpu_bmp, release_com_safe);
        typedef HRESULT (WINAPI *copy_bmp_t)(tt::IUnknown *, const void *, tt::IUnknown *, const void *);
        typedef HRESULT (WINAPI *map_t)(tt::IUnknown *, UINT32, D2D_MAPPED_W *);
        typedef HRESULT (WINAPI *unmap_t)(tt::IUnknown *);
        auto fn_copy_bmp = (copy_bmp_t)d2d_slot(cpu_bmp, 8);
        auto fn_map      = (map_t)d2d_slot(cpu_bmp, 14, false);
        auto fn_unmap_ok = (unmap_t)d2d_slot(cpu_bmp, 15, false);
        if (!fn_copy_bmp || !fn_map || !fn_unmap_ok) {
            cpu_guard.end(); release_com_safe(cpu_bmp);
            rt_guard.end(); release_com_safe(rt_bmp);
            dc_guard.end(); release_com_safe(dc);
            return E_FAIL;
        }

        {
            tt::AppCall app;
            hr = fn_copy_bmp(cpu_bmp, nullptr, rt_bmp, nullptr);
        }
        if (SUCCEEDED(hr)) {
            D2D_MAPPED_W mapped = {};
            { tt::AppCall app; hr = fn_map(cpu_bmp, 1u /* READ */, &mapped); }
            if (SUCCEEDED(hr)) {
                auto unmap_fn = [](void *b) {
                    if (auto fn_u = (unmap_t)d2d_slot(static_cast<tt::IUnknown *>(b), 15)) {
                        tt::AppCall app;
                        fn_u(static_cast<tt::IUnknown *>(b));
                    }
                };
                tt::UnwindUndo map_guard(cpu_bmp, unmap_fn);
                wic_buf copy;
                size_t mapped_tot = 0;
                if (!mapped.bits || mapped.pitch < stride_sz ||
                    !tt::checked_mul((size_t)h, (size_t)mapped.pitch, &mapped_tot)) {
                    hr = E_FAIL;
                } else if (!copy.alloc(total_sz)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    bool ok_read = true;
                    for (UINT32 y = 0; y < h; ++y) {
                        if (!tt_peek_copy(copy.p + (size_t)y * stride_sz,
                                          mapped.bits + (size_t)y * mapped.pitch, stride_sz)) {
                            ok_read = false;
                            break;
                        }
                    }
                    if (!ok_read) hr = E_FAIL;
                    else {
                        hr = fac_->CreateBitmapFromMemory(w, h, wpf->guid, (UINT)stride_sz, (UINT)total_sz, copy.p, out_bmp);
                        if (SUCCEEDED(hr) && *out_bmp) (*out_bmp)->SetResolution(dpix, dpiy);
                    }
                }
                map_guard.end();
                unmap_fn(cpu_bmp);
            }
        }

        cpu_guard.end(); release_com_safe(cpu_bmp);
        rt_guard.end(); release_com_safe(rt_bmp);
        dc_guard.end(); release_com_safe(dc);
        if (SUCCEEDED(hr)) {
            *out_pf = wpf;
            *out_w = w;
            *out_h = h;
            *out_dpix = dpix;
            *out_dpiy = dpiy;
        }
        return hr;
    }

    LONG own_refs_ = 1;
public:
    WicImageEncoder(IWICImagingFactory_ *f, tt::IUnknown *dev) : fac_(f), d2d_dev_(dev) { fac_->AddRef(); }
    ~WicImageEncoder() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WicImageEncoder *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (tt::IUnknown *d = self->d2d_dev_) {
            self->d2d_dev_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_wic_imgenc::release_com_safe(d);
        }
        if (IWICImagingFactory_ *f = self->fac_) {
            self->fac_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            f->Release();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI WIC_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI WIC_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &tt_wic_imgenc::IID_IWICImageEncoder_ });
    }

    HRESULT WINAPI WriteFrame(tt::IUnknown *image, IWICBitmapFrameEncode_ *frame,
                              const tt_wic_imgenc::WICImageParameters_ *params) override
    {
        SelfPin pin(this);
        if (!image || !frame || !tt_probe_com_iface(frame, 13, true)) return E_INVALIDARG;
        IWICBitmap_ *bmp = nullptr;
        const wic_pf *wpf = nullptr;
        UINT w = 0, h = 0;
        double dpix = 96.0, dpiy = 96.0;
        HRESULT hr = render_to_wic(image, params, &bmp, &wpf, &w, &h, &dpix, &dpiy);
        if (FAILED(hr) || !bmp) return FAILED(hr) ? hr : E_FAIL;
        tt::UnwindUndo bg(bmp, tt_wic_imgenc::release_com_safe);

        { tt::AppCall app; hr = frame->SetSize(w, h); }
        if (SUCCEEDED(hr)) { tt::AppCall app; hr = frame->SetResolution(dpix, dpiy); }
        GUID target_pf = *wpf->guid;
        if (SUCCEEDED(hr)) { tt::AppCall app; hr = frame->SetPixelFormat(&target_pf); }
        if (SUCCEEDED(hr)) {
            IWICBitmapSource_ *src = bmp;
            IWICFormatConverter_ *conv = nullptr;
            if (target_pf != *wpf->guid) {
                hr = fac_->CreateFormatConverter(&conv);
                if (SUCCEEDED(hr) && conv) {
                    hr = conv->Initialize(bmp, &target_pf, 0, nullptr, 0.0, 0);
                    if (SUCCEEDED(hr)) src = conv;
                }
            }
            tt::UnwindUndo cg(conv, tt_wic_imgenc::release_com_safe);
            if (SUCCEEDED(hr)) { tt::AppCall app; hr = frame->WriteSource(src, nullptr); }
            cg.end();
            if (conv) conv->Release();
        }
        bg.end();
        bmp->Release();
        return hr;
    }

    HRESULT WINAPI WriteFrameThumbnail(tt::IUnknown *image, IWICBitmapFrameEncode_ *frame,
                                       const tt_wic_imgenc::WICImageParameters_ *params) override
    {
        SelfPin pin(this);
        if (!image || !frame || !tt_probe_com_iface(frame, 13, true)) return E_INVALIDARG;
        IWICBitmap_ *bmp = nullptr;
        const wic_pf *wpf = nullptr;
        UINT w = 0, h = 0;
        double dpix = 96.0, dpiy = 96.0;
        HRESULT hr = render_to_wic(image, params, &bmp, &wpf, &w, &h, &dpix, &dpiy);
        if (FAILED(hr) || !bmp) return FAILED(hr) ? hr : E_FAIL;
        tt::UnwindUndo bg(bmp, tt_wic_imgenc::release_com_safe);
        { tt::AppCall app; hr = frame->SetThumbnail(bmp); }
        bg.end();
        bmp->Release();
        return hr;
    }

    HRESULT WINAPI WriteThumbnail(tt::IUnknown *image, IWICBitmapEncoder_ *enc,
                                  const tt_wic_imgenc::WICImageParameters_ *params) override
    {
        SelfPin pin(this);
        if (!image || !enc || !tt_probe_com_iface(enc, 12, true)) return E_INVALIDARG;
        IWICBitmap_ *bmp = nullptr;
        const wic_pf *wpf = nullptr;
        UINT w = 0, h = 0;
        double dpix = 96.0, dpiy = 96.0;
        HRESULT hr = render_to_wic(image, params, &bmp, &wpf, &w, &h, &dpix, &dpiy);
        if (FAILED(hr) || !bmp) return FAILED(hr) ? hr : E_FAIL;
        tt::UnwindUndo bg(bmp, tt_wic_imgenc::release_com_safe);
        { tt::AppCall app; hr = enc->SetThumbnail(bmp); }
        bg.end();
        bmp->Release();
        return hr;
    }
};
} /* namespace */

static WINAPI HRESULT wic_create_image_encoder_impl(IWICImagingFactory_ *fac, tt::IUnknown *device, tt::IUnknown **e)
{
    if (!e || !wic_poke_null((void **)e)) return E_INVALIDARG;
    if (!device || !tt_probe_com_iface(device, 3, true)) return E_INVALIDARG;
    /* Win11 26100 (S138-RP-02): CreateImageEncoder accepts any non-NULL IUnknown* and defers ID2D1Device QI to Write* */
    { tt::AppCall app; device->AddRef(); }
    auto *enc = new (std::nothrow) WicImageEncoder(fac, device);
    if (!enc) { tt_wic_imgenc::release_com_safe(device); return E_OUTOFMEMORY; }
    tt::IUnknown *iface = static_cast<tt::IUnknown *>(enc);
    if (!wic_poke_val(e, iface)) { enc->Release(); return E_INVALIDARG; }
    return S_OK;
}

namespace {
class WicFastMetadataEncoder final : public tt::Com<WicFastMetadataEncoder, IWICFastMetadataEncoder_> {
    IWICMetadataQueryWriter_ *qw_ = nullptr;
    IStream_ *stream_ = nullptr;
    std::vector<std::pair<std::u16string, uint64_t>> init_sig_;
    using SigVec = std::vector<std::pair<std::u16string, uint64_t>>;
    struct SnapItems {
        std::vector<std::pair<std::u16string, PROPVARIANT>> v;
    };
    static void drop_snap_items(SnapItems *s)
    {
        while (!s->v.empty()) {
            PROPVARIANT pv = s->v.back().second;
            s->v.pop_back();
            wic_pv_clear(&pv);
        }
    }
    static HRESULT snapshot_sig(IWICMetadataQueryWriter_ *qw, SigVec &out)
    {
        out.clear();
        if (!qw) return S_OK;
        tt::Box<SnapItems, drop_snap_items> items;
        if (!items) return E_OUTOFMEMORY;
        wic_query_writer_items(qw, items->v);
        if (!items->v.empty() && !tt::try_vec_grow(out, items->v.size())) return E_OUTOFMEMORY;
        for (auto &it : items->v) {
            uint64_t h = (uint64_t)it.second.vt * 0x9e3779b97f4a7c15ull;
            if (it.second.vt == VT_LPSTR || it.second.vt == VT_LPWSTR) {
                if (it.second.pwszVal) {
                    const BYTE *p = (const BYTE *)it.second.pwszVal;
                    size_t n = it.second.vt == VT_LPSTR ? strlen((const char *)p) : tt_wcslen(it.second.pwszVal) * 2;
                    h = (h ^ (uint64_t)n) * 1099511628211ull;
                    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211ull;
                }
            } else if (it.second.vt == VT_BLOB) {
                h = (h ^ (uint64_t)it.second.blob.cbSize) * 1099511628211ull;
                if (it.second.blob.pBlobData) {
                    for (ULONG i = 0; i < it.second.blob.cbSize; i++)
                        h = (h ^ it.second.blob.pBlobData[i]) * 1099511628211ull;
                }
            } else {
                h ^= it.second.uhVal;
            }
            out.emplace_back(std::move(it.first), h);
            PROPVARIANT pv = it.second;
            memset(&it.second, 0, sizeof(it.second));
            wic_pv_clear(&pv);
        }
        items->v.clear();
        return S_OK;
    }
    LONG own_refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *e = static_cast<WicFastMetadataEncoder *>(p);
        if (!e) return;
        if (!tt_unwind_ending && (e->qw_ || e->stream_)) {
            tt::UnwindUndo retry(e, destroy);
            if (e->qw_) {
                IWICMetadataQueryWriter_ *qw = e->qw_;
                e->qw_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(qw);
            }
            if (e->stream_) {
                IStream_ *s = e->stream_;
                e->stream_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            retry.end();
        }
        delete e;
    }
public:
    WicFastMetadataEncoder(IWICMetadataQueryWriter_ *qw, IStream_ *s) : qw_(qw), stream_(s) {}
    HRESULT init() { return snapshot_sig(qw_, init_sig_); }
    ~WicFastMetadataEncoder() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        if (!tt_probe_out_ptr(o)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!tt_probe_read_guid(piid, &g)) return E_POINTER;
        return qi(g, o, { &IID_IWICFastMetadataEncoder });
    }
    HRESULT WINAPI Commit() override
    {
        if (!qw_) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICFastMetadataEncoder_ *>(this));
        {
            tt::BoxVec<std::pair<std::u16string, uint64_t>> cur;
            if (!cur.v) return E_OUTOFMEMORY;
            HRESULT shr = snapshot_sig(qw_, *cur.v);
            if (FAILED(shr)) return shr;
            if (*cur.v == init_sig_) return S_OK;
        }
        if (!stream_) return (HRESULT)0x88982f8cu; /* WINCODEC_ERR_INSUFFICIENTBUFFER */
        if (!tt_probe_com_slots(stream_, { 4 })) return WINCODEC_ERR_STREAMWRITE;
        /* Verify stream is writable; modified metadata without reserved padding requires full re-encode */
        BYTE z = 0;
        HRESULT hr = tt_istream_write_exact(stream_, &z, 0, nullptr, WINCODEC_ERR_STREAMWRITE, false, false);
        if (FAILED(hr)) return WINCODEC_ERR_STREAMWRITE;
        return (HRESULT)0x88982f8cu; /* WINCODEC_ERR_INSUFFICIENTBUFFER */
    }
    HRESULT WINAPI GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) override
    {
        if (!tt_probe_out_ptr((void **)w)) return E_INVALIDARG;
        if (!qw_) return WINCODEC_ERR_WRONGSTATE;
        qw_->AddRef();
        if (!tt_probe_poke_copy(w, &qw_, sizeof(qw_))) { qw_->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};
} /* namespace */

extern IStream_ *wic_decoder_backing_stream(IWICBitmapDecoder_ *d);
extern IStream_ *wic_frame_backing_stream(IWICBitmapFrameDecode_ *f);

static HRESULT wic_create_fast_meta_encoder_from_qr(IWICMetadataQueryReader_ *qr, IStream_ *backing, IWICFastMetadataEncoder_ **e)
{
    tt::UnwindUndo b_undo(backing, [](void *p) { if (p) tt::com_release_safe((IStream_ *)p); });
    if (!e || !wic_poke_null((void **)e) || !tt_probe_com_slots(qr, { 3, 5, 6 })) {
        b_undo.end(); if (backing) tt::com_release_safe(backing); return E_INVALIDARG;
    }
    GUID container = {};
    HRESULT hr;
    { tt::AppCall app; hr = qr->GetContainerFormat(&container); }
    if (FAILED(hr)) { b_undo.end(); if (backing) tt::com_release_safe(backing); return hr; }
    IWICMetadataQueryWriter_ *qw = wic_query_writer(container);
    if (!qw) { b_undo.end(); if (backing) tt::com_release_safe(backing); return E_OUTOFMEMORY; }
    tt::UnwindUndo qw_undo(qw, [](void *p) { if (p) ((IWICMetadataQueryWriter_ *)p)->Release(); });
    IEnumString_ *en = nullptr;
    { tt::AppCall app; hr = qr->GetEnumerator(&en); }
    if (SUCCEEDED(hr) && en && tt_probe_com_slots(en, { 3 })) {
        tt::UnwindUndo en_undo(en, [](void *p) { tt::com_release_safe((IEnumString_ *)p); });
        for (;;) {
            WCHAR *name = nullptr;
            ULONG got = 0;
            { tt::AppCall app; hr = en->Next(1, &name, &got); }
            if (hr != S_OK || !got || !name) break;
            tt::UnwindUndo name_undo(name, [](void *p) { if (p) tt_CoTaskMemFree(p); });
            PROPVARIANT pv = {};
            HRESULT ghr;
            { tt::AppCall app; ghr = qr->GetMetadataByName(name, &pv); }
            if (SUCCEEDED(ghr) && pv.vt != VT_UNKNOWN && pv.vt != VT_EMPTY)
                (void)qw->SetMetadataByName(name, &pv);
            wic_pv_clear(&pv);
            name_undo.end();
            tt_CoTaskMemFree(name);
        }
        en_undo.end();
        tt::com_release_safe(en);
    } else if (SUCCEEDED(hr) && en) {
        tt::com_release_safe(en);
    }
    auto *fme = new (std::nothrow) WicFastMetadataEncoder(qw, backing);
    if (!fme) { qw_undo.end(); qw->Release(); b_undo.end(); if (backing) tt::com_release_safe(backing); return E_OUTOFMEMORY; }
    qw_undo.end();
    b_undo.end();
    tt::UnwindUndo fme_undo(fme, [](void *p) { if (p) static_cast<WicFastMetadataEncoder *>(p)->Release(); });
    hr = fme->init();
    fme_undo.end();
    if (FAILED(hr)) { fme->Release(); return hr; }
    IWICFastMetadataEncoder_ *iface = fme;
    if (!wic_poke_val(e, iface)) { fme->Release(); return E_INVALIDARG; }
    return S_OK;
}

namespace { /* reopen anonymous namespace for Factory */
static std::atomic<bool> g_wic_cache_warm{false};
class Factory final : public tt::Com<Factory, IWICComponentFactory_> {
public:
    Factory() { wic_mark_cache_warm(); }
    struct Factory2Sub final : IWICImagingFactory2_ {
        Factory *outer;
        explicit Factory2Sub(Factory *o) : outer(o) {}
        HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI WIC_NOSP Release() override { return outer->Release(); }
        HRESULT WINAPI CreateDecoderFromFilename(const WCHAR *a, const GUID *b, DWORD c, DWORD d, IWICBitmapDecoder_ **e) override { return outer->CreateDecoderFromFilename(a, b, c, d, e); }
        HRESULT WINAPI CreateDecoderFromStream(IStream_ *a, const GUID *b, DWORD c, IWICBitmapDecoder_ **d) override { return outer->CreateDecoderFromStream(a, b, c, d); }
        HRESULT WINAPI CreateDecoderFromFileHandle(ULONG_PTR a, const GUID *b, DWORD c, IWICBitmapDecoder_ **d) override { return outer->CreateDecoderFromFileHandle(a, b, c, d); }
        HRESULT WINAPI CreateComponentInfo(const GUID *a, IWICComponentInfo_ **b) override { return outer->CreateComponentInfo(a, b); }
        HRESULT WINAPI CreateDecoder(const GUID *a, const GUID *b, IWICBitmapDecoder_ **c) override { return outer->CreateDecoder(a, b, c); }
        HRESULT WINAPI CreateEncoder(const GUID *a, const GUID *b, IWICBitmapEncoder_ **c) override { return outer->CreateEncoder(a, b, c); }
        HRESULT WINAPI CreatePalette(IWICPalette_ **a) override { return outer->CreatePalette(a); }
        HRESULT WINAPI CreateFormatConverter(IWICFormatConverter_ **a) override { return outer->CreateFormatConverter(a); }
        HRESULT WINAPI CreateBitmapScaler(IWICBitmapScaler_ **a) override { return outer->CreateBitmapScaler(a); }
        HRESULT WINAPI CreateBitmapClipper(IWICBitmapClipper_ **a) override { return outer->CreateBitmapClipper(a); }
        HRESULT WINAPI CreateBitmapFlipRotator(IWICBitmapFlipRotator_ **a) override { return outer->CreateBitmapFlipRotator(a); }
        HRESULT WINAPI CreateStream(IWICStream_ **a) override { if (!a) return E_INVALIDARG; return outer->CreateStream(a); }
        HRESULT WINAPI CreateColorContext(IWICColorContext_ **a) override { return outer->CreateColorContext(a); }
        HRESULT WINAPI CreateColorTransformer(IWICColorTransform_ **a) override { return outer->CreateColorTransformer(a); }
        HRESULT WINAPI WIC_NOSP CreateBitmap(UINT a, UINT b, const GUID *c, DWORD d, IWICBitmap_ **e) override { return outer->CreateBitmap(a, b, c, d, e); }
        HRESULT WINAPI CreateBitmapFromSource(IWICBitmapSource_ *a, DWORD b, IWICBitmap_ **c) override { return outer->CreateBitmapFromSource(a, b, c); }
        HRESULT WINAPI CreateBitmapFromSourceRect(IWICBitmapSource_ *a, UINT b, UINT c, UINT d, UINT e, IWICBitmap_ **f) override { return outer->CreateBitmapFromSourceRect(a, b, c, d, e, f); }
        HRESULT WINAPI CreateBitmapFromMemory(UINT a, UINT b, const GUID *c, UINT d, UINT e, BYTE *f, IWICBitmap_ **g) override { return outer->CreateBitmapFromMemory(a, b, c, d, e, f, g); }
        HRESULT WINAPI CreateBitmapFromHBITMAP(HANDLE a, HANDLE b, DWORD c, IWICBitmap_ **d) override { return outer->CreateBitmapFromHBITMAP(a, b, c, d); }
        HRESULT WINAPI CreateBitmapFromHICON(HICON a, IWICBitmap_ **b) override { return outer->CreateBitmapFromHICON(a, b); }
        HRESULT WINAPI CreateComponentEnumerator(DWORD a, DWORD b, IEnumUnknown_ **c) override { return outer->CreateComponentEnumerator(a, b, c); }
        HRESULT WINAPI CreateFastMetadataEncoderFromDecoder(IWICBitmapDecoder_ *a, IWICFastMetadataEncoder_ **b) override { return outer->CreateFastMetadataEncoderFromDecoder(a, b); }
        HRESULT WINAPI CreateFastMetadataEncoderFromFrameDecode(IWICBitmapFrameDecode_ *a, IWICFastMetadataEncoder_ **b) override { return outer->CreateFastMetadataEncoderFromFrameDecode(a, b); }
        HRESULT WINAPI CreateQueryWriter(const GUID *a, const GUID *b, IWICMetadataQueryWriter_ **c) override { return outer->CreateQueryWriter(a, b, c); }
        HRESULT WINAPI CreateQueryWriterFromReader(IWICMetadataQueryReader_ *a, const GUID *b, IWICMetadataQueryWriter_ **c) override { return outer->CreateQueryWriterFromReader(a, b, c); }
        HRESULT WINAPI WIC_NOSP CreateImageEncoder(tt::IUnknown *device, tt::IUnknown **e) override
        {
            return wic_create_image_encoder_impl(outer, device, e);
        }
    };
    Factory2Sub fac2{this};
    HRESULT WINAPI WIC_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        if (!wic_poke_null(o)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof(g))) return E_INVALIDARG;
        if (g == IID_IWICImagingFactory2) {
            AddRef();
            void *iface = static_cast<IWICImagingFactory2_ *>(&fac2);
            if (!wic_poke_val(o, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, o, { &IID_IWICImagingFactory, &IID_IWICComponentFactory });
    }
    HRESULT WINAPI CreateDecoderFromFilename(const WCHAR *name, const GUID *vendor, DWORD access, DWORD opt, IWICBitmapDecoder_ **d) override
    {
        if (!tt_probe_out_ptr((void **)d) || !name) return E_INVALIDARG;
        IWICStream_ *s = nullptr;
        HRESULT hr = wic_create_stream(&s);
        if (FAILED(hr)) return hr;
        tt::UnwindUndo s_undo(s, [](void *p) { if (p) static_cast<IWICStream_ *>(p)->Release(); });
        hr = s->InitializeFromFilename(name, access ? access : 0x80000000);
        if (SUCCEEDED(hr)) hr = CreateDecoderFromStream(s, vendor, opt, d);
        s_undo.end();
        s->Release();
        return hr;
    }
    HRESULT WINAPI CreateDecoderFromStream(IStream_ *s, const GUID *vendor, DWORD opt, IWICBitmapDecoder_ **d) override
    {
        if (!tt_probe_out_ptr((void **)d) || !tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
        if (vendor && !tt_probe_read_guid(vendor)) return E_INVALIDARG;
        uint64_t saved = 0, size = 0;
        bool has_saved = SUCCEEDED(tt_istream_seek(s, 0, 1, &saved, true));
        BYTE head[128]; ULONG got = 0;
        HRESULT hr = S_OK;
        if (has_saved && saved > 0 && saved <= (uint64_t)INT64_MAX) {
            if (!stream_length(s, &size)) size = saved + sizeof head;
            (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
            ULONG want = size > saved ? (ULONG)std::min<uint64_t>(sizeof head, size - saved) : 0;
            size_t got_sz = 0;
            if (want) hr = tt_istream_read_exact(s, head, want, &got_sz, S_OK, false, true, true, 3, /*clamp_overread=*/true);
            got = (ULONG)got_sz;
            (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
        } else {
            hr = wic_stream_head(s, head, sizeof head, &got);
            (void)tt_istream_seek(s, 0, 0, nullptr, true);
        }
        if (FAILED(hr)) return hr;
        size_t n;
        const wic_codec *list = wic_codecs(&n);
        for (size_t i = 0; i < n; i++) {
            const wic_codec *c = &list[i];
            if (c->encoder || (c->available && !c->available()) || !wic_codec_matches(c, head, got)) continue;
            IWICBitmapDecoder_ *dec = nullptr;
            if (FAILED(c->create((void **)&dec)) || !dec) continue;
            tt::UnwindUndo dec_undo(dec, [](void *p) { if (p) static_cast<IWICBitmapDecoder_ *>(p)->Release(); });
            hr = dec->Initialize(s, opt);
            dec_undo.end();
            if (SUCCEEDED(hr)) {
                if (!wic_poke_val(d, dec)) { dec->Release(); return E_INVALIDARG; }
                return S_OK;
            }
            dec->Release();
            (void)tt_istream_seek(s, 0, 0, nullptr, true);
            return hr;
        }
        return WINCODEC_ERR_COMPONENTNOTFOUND;
    }
    HRESULT WINAPI CreateDecoderFromFileHandle(ULONG_PTR h, const GUID *vendor, DWORD opt, IWICBitmapDecoder_ **d) override
    {
        if (!tt_probe_out_ptr((void **)d)) return E_INVALIDARG;
        static void *sfp_slot_; setfp_fn const sfp = (setfp_fn)tt_cached_builtin(&sfp_slot_, "kernel32", "SetFilePointerEx");
        static void *gfs_slot_; getfs_fn const gfs = (getfs_fn)tt_cached_builtin(&gfs_slot_, "kernel32", "GetFileSizeEx");
        int64_t size = 0, pos;
        if (!gfs((HANDLE)h, &size) || !sfp((HANDLE)h, 0, &pos, 0)) return WIC_HR_WIN32(tt_get_last_error());
        if (size < 0) return E_OUTOFMEMORY;
        IWICStream_ *s = nullptr;
        DWORD ha = 0;
        if (tt::Ref obj = tt_ref_rights((HANDLE)h, TT_OBJ_FILE, &ha);
            obj && obj->u.file.fd >= 0 && !obj->u.file.pipe && !obj->u.file.sock &&
            !obj->u.file.hid && !obj->u.file.comm && !obj->u.file.overlapped &&
            !obj->u.file.is_dir && obj->u.file.link != TT_FILE_LINK &&
            !obj->u.file.disk && !obj->u.file.xusb && !obj->u.file.watch) {
            if (ha && !(ha & 1u /* FILE_READ_DATA */)) return WIC_HR_WIN32(5 /* ERROR_ACCESS_DENIED */);
            struct stat st = {};
            if (fstat(obj->u.file.fd, &st) == 0 && S_ISREG(st.st_mode)) {
                int dupfd = fcntl(obj->u.file.fd, F_DUPFD_CLOEXEC, 0);
                if (dupfd < 0) return WIC_HR_WIN32(tt_errno_to_win(errno));
                s = stream_from_fd(dupfd, (uint64_t)size);
                if (!s) return E_OUTOFMEMORY;
            }
        }
        if (!s) {
            if ((uint64_t)size > SIZE_MAX) return E_OUTOFMEMORY;
            BYTE *buf = size ? (BYTE *)malloc((size_t)size) : nullptr;
            if (size && !buf) return E_OUTOFMEMORY;
            size_t total = 0;
            while (total < (size_t)size) {
                DWORD chunk = (DWORD)std::min<size_t>((size_t)size - total, 16u << 20);
                DWORD got = 0;
                if (!tt_file_read_host((HANDLE)h, buf + total, chunk, &got, nullptr)) {
                    DWORD err = tt_get_last_error();
                    free(buf);
                    return WIC_HR_WIN32(err);
                }
                if (!got) break;
                total += got;
            }
            s = stream_from_buf(buf, total);
            if (!s) return E_OUTOFMEMORY;
        }
        tt::UnwindUndo s_undo(s, [](void *p) { if (p) static_cast<IWICStream_ *>(p)->Release(); });
        HRESULT hr = CreateDecoderFromStream(s, vendor, opt, d);
        s_undo.end();
        s->Release();
        return hr;
    }
    HRESULT WINAPI CreateComponentInfo(const GUID *clsid, IWICComponentInfo_ **info) override
    {
        GUID g{};
        if (!tt_probe_out_ptr((void **)info) || !clsid || !tt_peek_copy(&g, clsid, sizeof(g))) return E_INVALIDARG;
        IWICComponentInfo_ *ci = nullptr;
        HRESULT hr = wic_create_component_info(g, &ci);
        if (SUCCEEDED(hr) && ci && !wic_poke_val(info, ci)) { ci->Release(); return E_INVALIDARG; }
        return hr;
    }
    HRESULT WINAPI CreateDecoder(const GUID *container, const GUID *vendor, IWICBitmapDecoder_ **d) override
    {
        GUID g{};
        if (!tt_probe_out_ptr((void **)d) || !container || !tt_peek_copy(&g, container, sizeof(g))) return E_INVALIDARG;
        if (vendor && !tt_probe_read_guid(vendor)) return E_INVALIDARG;
        const wic_codec *c = wic_find_codec(g, false);
        if (!c || (c->available && !c->available())) return WINCODEC_ERR_COMPONENTNOTFOUND;
        IWICBitmapDecoder_ *dec = nullptr;
        HRESULT hr = c->create((void **)&dec);
        if (SUCCEEDED(hr) && dec && !wic_poke_val(d, dec)) { dec->Release(); return E_INVALIDARG; }
        return hr;
    }
    HRESULT WINAPI CreateEncoder(const GUID *container, const GUID *vendor, IWICBitmapEncoder_ **e) override
    {
        GUID g{};
        if (!tt_probe_out_ptr((void **)e) || !container || !tt_peek_copy(&g, container, sizeof(g))) return E_INVALIDARG;
        if (vendor && !tt_probe_read_guid(vendor)) return E_INVALIDARG;
        const wic_codec *c = wic_find_codec(g, true);
        if (!c || (c->available && !c->available())) return WINCODEC_ERR_COMPONENTNOTFOUND;
        IWICBitmapEncoder_ *enc = nullptr;
        HRESULT hr = c->create((void **)&enc);
        if (SUCCEEDED(hr) && enc && !wic_poke_val(e, enc)) { enc->Release(); return E_INVALIDARG; }
        return hr;
    }
    HRESULT WINAPI CreatePalette(IWICPalette_ **p) override { return wic_create_palette(p); }
    HRESULT WINAPI CreateFormatConverter(IWICFormatConverter_ **c) override { return wic_create_converter(c); }
    HRESULT WINAPI CreateBitmapScaler(IWICBitmapScaler_ **s) override
    {
        if (!tt_probe_out_ptr((void **)s)) return E_INVALIDARG;
        Scaler *obj = new (std::nothrow) Scaler();
        if (!obj) return E_OUTOFMEMORY;
        IWICBitmapScaler_ *iface = obj;
        if (!wic_poke_val(s, iface)) { obj->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBitmapClipper(IWICBitmapClipper_ **c) override
    {
        if (!tt_probe_out_ptr((void **)c)) return E_INVALIDARG;
        Clipper *obj = new (std::nothrow) Clipper();
        if (!obj) return E_OUTOFMEMORY;
        IWICBitmapClipper_ *iface = obj;
        if (!wic_poke_val(c, iface)) { obj->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBitmapFlipRotator(IWICBitmapFlipRotator_ **f) override
    {
        if (!tt_probe_out_ptr((void **)f)) return E_INVALIDARG;
        FlipRotator *obj = new (std::nothrow) FlipRotator();
        if (!obj) return E_OUTOFMEMORY;
        IWICBitmapFlipRotator_ *iface = obj;
        if (!wic_poke_val(f, iface)) { obj->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateStream(IWICStream_ **s) override { if (!s) return E_INVALIDARG; return wic_create_stream(s); }
    HRESULT WINAPI CreateColorContext(IWICColorContext_ **c) override { return wic_create_color_context(c); }
    HRESULT WINAPI CreateColorTransformer(IWICColorTransform_ **t) override { return wic_create_color_transformer(t); }
    HRESULT WINAPI WIC_NOSP CreateBitmap(UINT w, UINT h, const GUID *fmt, DWORD opt, IWICBitmap_ **b) override
    {
        if (!fmt || !b || !wic_poke_null((void **)b)) return E_INVALIDARG;
        GUID g{};
        if (!tt_peek_copy(&g, fmt, sizeof(g))) return E_INVALIDARG;
        if (opt == WICBitmapNoCache) return E_INVALIDARG;
        if (opt > WICBitmapCacheOnLoad) return E_OUTOFMEMORY;
        Bitmap *bm = nullptr;
        HRESULT hr = new_bitmap(w, h, g, &bm);
        if (SUCCEEDED(hr)) {
            IWICBitmap_ *iface = bm;
            if (!wic_poke_val(b, iface)) { bm->Release(); return E_INVALIDARG; }
        }
        return hr;
    }
    HRESULT WINAPI CreateBitmapFromSource(IWICBitmapSource_ *s, DWORD opt, IWICBitmap_ **b) override
    {
        if (!tt_probe_out_ptr((void **)b) || !tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
        if (opt == 0 /* WICBitmapNoCache */) {
            IWICBitmap_ *bm = nullptr;
            HRESULT qhr;
            { GUID iid_bmp = IID_IWICBitmap; asm volatile("" : "+m"(iid_bmp)); tt::AppCall app; qhr = s->QueryInterface(iid_bmp, (void **)&bm); }
            if (SUCCEEDED(qhr) && bm) {
                if (!tt_poke(b, bm)) { tt::com_release_safe(bm); return E_INVALIDARG; }
                return S_OK;
            }
            return E_NOTIMPL;
        }
        UINT w, h; HRESULT hr;
        { tt::AppCall app; hr = s->GetSize(&w, &h); }
        if (FAILED(hr)) return hr;
        return CreateBitmapFromSourceRect(s, 0, 0, w, h, b);
    }
    HRESULT WINAPI CreateBitmapFromSourceRect(IWICBitmapSource_ *s, UINT x, UINT y, UINT w, UINT h, IWICBitmap_ **b) override
    {
        if (!tt_probe_out_ptr((void **)b) || !tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
        UINT sw, sh; GUID g;
        HRESULT hr;
        { tt::AppCall app; hr = s->GetSize(&sw, &sh); }
        if (FAILED(hr)) return hr;
        { tt::AppCall app; hr = s->GetPixelFormat(&g); }
        if (FAILED(hr)) return hr;
        if (x >= sw || y >= sh) return E_INVALIDARG;
        w = std::min(w, sw - x); h = std::min(h, sh - y);
        Bitmap *bm;
        if (FAILED(hr = new_bitmap(w, h, g, &bm))) return hr;
        tt::UnwindUndo bm_undo(bm, [](void *p) { ((Bitmap *)p)->Release(); });
        WICRect r = { (INT)x, (INT)y, (INT)w, (INT)h };
        { tt::AppCall app; hr = s->CopyPixels(&r, bm->stride, bm->stride * h, bm->data); }
        if (FAILED(hr)) { bm_undo.end(); bm->Release(); return hr; }
        if (bm->pf->flags & PF_INDEXED) {
            IWICPalette_ *p = nullptr;
            if (FAILED(hr = wic_create_palette(&p)) || !p) { bm_undo.end(); bm->Release(); return FAILED(hr) ? hr : E_OUTOFMEMORY; }
            tt::UnwindUndo p_undo(p, [](void *p0) { ((IWICPalette_ *)p0)->Release(); });
            HRESULT phr;
            { tt::AppCall app; phr = s->CopyPalette(p); }
            if (phr == S_OK) bm->SetPalette(p);
            p_undo.end();
            p->Release();
        }
        double dx, dy;
        HRESULT rhr;
        { tt::AppCall app; rhr = s->GetResolution(&dx, &dy); }
        if (rhr == S_OK) { bm->dx = dx; bm->dy = dy; }
        bm_undo.end();
        IWICBitmap_ *iface = bm;
        if (!wic_poke_val(b, iface)) { bm->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBitmapFromMemory(UINT w, UINT h, const GUID *fmt, UINT stride, UINT size, BYTE *buf, IWICBitmap_ **b) override
    {
        GUID fg{};
        if (!tt_probe_out_ptr((void **)b) || !fmt || !buf || !tt_peek_copy(&fg, fmt, sizeof(fg))) return E_INVALIDARG;
        const wic_pf *pf = wic_pf_find(fg);
        if (!pf || !pf->bpp) return WINCODEC_ERR_COMPONENTNOTFOUND;
        if (!w || !h) return E_INVALIDARG;
        uint64_t rb = ((uint64_t)pf->bpp * w + 7) / 8;
        if (stride < rb) return E_INVALIDARG;
        if (size < rb || (h > 1 && (uint64_t)stride > (size - rb) / (h - 1))) return WINCODEC_ERR_INSUFFICIENTBUFFER;
        uint64_t span = (uint64_t)stride * (h - 1) + rb;
        if (span > SIZE_MAX || !tt_mem_readable(buf, (size_t)span)) return E_INVALIDARG;
        return wic_create_bitmap_mem(w, h, fg, stride, buf, size, b);
    }
    HRESULT WINAPI CreateBitmapFromHBITMAP(HANDLE hbm, HANDLE hpal, DWORD opt, IWICBitmap_ **b) override
    {
        if (!tt_probe_out_ptr((void **)b)) return E_INVALIDARG;
        if (!hbm) return (HRESULT)0x88982f94u;
        BITMAP_ bm;
        if (!GDI_API("gdi32", "GetObjectW", getobject_fn)(hbm, sizeof bm, &bm)) return (HRESULT)0x88982f94u;
        int bpp = bm.bmBitsPixel;
        const GUID *fmt;
        std::vector<WICColor> pal;
        if (hpal) {
            UINT pn = GDI_API("gdi32", "GetPaletteEntries", getpalentries_fn)(hpal, 0, 0, nullptr);
            if (!pn) return (HRESULT)0x88982f94u;
            bpp = pn <= 2 ? 1 : pn <= 16 ? 4 : 8;
            fmt = bpp == 1 ? &GUID_WICPixelFormat1bppIndexed : bpp == 4 ? &GUID_WICPixelFormat4bppIndexed : &GUID_WICPixelFormat8bppIndexed;
            UINT n = 1u << bpp;
            UINT cnt = std::min(pn, n);
            std::vector<DWORD> entries(cnt, 0);
            UINT got_pal = GDI_API("gdi32", "GetPaletteEntries", getpalentries_fn)(hpal, 0, cnt, entries.data());
            pal.assign(n, 0xff000000u);
            for (UINT i = 0; i < got_pal && i < n; i++) {
                DWORD e = entries[i];
                pal[i] = 0xff000000u | ((e & 0xffu) << 16) | (e & 0xff00u) | ((e >> 16) & 0xffu);
            }
            /* Win11 GetDIBits in CreateBitmapFromHBITMAP maps 8bpp pixels through the DC's DEFAULT_PALETTE
             * while attaching hpal's entries to the resulting IWICBitmap palette (bitmap.c:943). */
            std::vector<WICColor> qpal = pal;
            if (bpp == 8) {
                typedef HANDLE (WINAPI *getstock_fn)(int);
                HANDLE def_pal = GDI_API("gdi32", "GetStockObject", getstock_fn)(15 /* DEFAULT_PALETTE */);
                DWORD def_entries[256] = {};
                UINT dgot = def_pal ? GDI_API("gdi32", "GetPaletteEntries", getpalentries_fn)(def_pal, 0, 256, def_entries) : 0;
                if (dgot) {
                    qpal.assign(256, 0xff000000u);
                    for (UINT i = 0; i < dgot && i < 256; i++) {
                        DWORD e = def_entries[i];
                        qpal[i] = 0xff000000u | ((e & 0xffu) << 16) | (e & 0xff00u) | ((e >> 16) & 0xffu);
                    }
                }
            }
            wic_buf bgra; UINT w = 0, h = 0, sstride = 0;
            HRESULT hr = hbitmap_bits(hbm, 32, bgra, w, h, sstride, nullptr);
            if (FAILED(hr)) return hr;
            uint64_t dstride64 = 0;
            size_t dbytes = 0;
            wic_buf dst;
            if (!tt_dib_stride(w, bpp, &dstride64) || dstride64 > 0xffffffffull || !wic_alloc_size(dstride64, h, 1, &dbytes) || !dst.alloc(dbytes)) return E_OUTOFMEMORY;
            wic_convert(wic_pf_find(GUID_WICPixelFormat32bppBGRA), bgra.p, sstride, wic_pf_find(*fmt), dst.p, (UINT)dstride64, w, h, nullptr, 0, qpal.data(), (UINT)qpal.size(), 0);
            IWICBitmap_ *out;
            hr = wic_create_bitmap_mem(w, h, *fmt, (UINT)dstride64, dst.p, dst.n, &out);
            if (FAILED(hr)) return hr;
            IWICPalette_ *p = nullptr;
            if (FAILED(hr = wic_create_palette(&p)) || !p) { out->Release(); return FAILED(hr) ? hr : E_OUTOFMEMORY; }
            p->InitializeCustom(pal.data(), (UINT)pal.size()); out->SetPalette(p); p->Release();
            if (!tt_probe_poke_copy(b, &out, sizeof(out))) { out->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        if (bpp == 32) fmt = opt == 0 ? &GUID_WICPixelFormat32bppBGRA : opt == 1 ? &GUID_WICPixelFormat32bppPBGRA : &GUID_WICPixelFormat32bppBGR;
        else if (bpp == 24) fmt = &GUID_WICPixelFormat24bppBGR;
        else if (bpp == 16) fmt = &GUID_WICPixelFormat16bppBGR555;
        else if (bpp == 8) fmt = &GUID_WICPixelFormat8bppIndexed;
        else if (bpp == 4) fmt = &GUID_WICPixelFormat4bppIndexed;
        else if (bpp == 1) fmt = &GUID_WICPixelFormat1bppIndexed;
        else { bpp = 32; fmt = &GUID_WICPixelFormat32bppBGR; }
        wic_buf px; UINT w = 0, h = 0, stride = 0;
        HRESULT hr = hbitmap_bits(hbm, bpp, px, w, h, stride, &pal);
        if (FAILED(hr)) return hr;
        IWICBitmap_ *out;
        hr = wic_create_bitmap_mem(w, h, *fmt, stride, px.p, px.n, &out);
        if (FAILED(hr)) return hr;
        if (!pal.empty()) {
            IWICPalette_ *p = nullptr;
            if (FAILED(hr = wic_create_palette(&p)) || !p) { out->Release(); return FAILED(hr) ? hr : E_OUTOFMEMORY; }
            p->InitializeCustom(pal.data(), (UINT)pal.size()); out->SetPalette(p); p->Release();
        }
        if (!tt_probe_poke_copy(b, &out, sizeof(out))) { out->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBitmapFromHICON(HICON icon, IWICBitmap_ **b) override
    {
        if (!tt_probe_out_ptr((void **)b)) return E_INVALIDARG;
        if (!icon) return WIC_HR_WIN32(1402);
        ICONINFO_ ii;
        if (!GDI_API("user32", "GetIconInfo", geticoninfo_fn)(icon, &ii)) return WIC_HR_WIN32(tt_get_last_error() ? tt_get_last_error() : 1402);
        wic_buf color, mask; UINT w = 0, h = 0, mw = 0, mh = 0, cs = 0, ms = 0;
        HRESULT hr = S_OK;
        if (ii.hbmColor) hr = hbitmap_bits(ii.hbmColor, 32, color, w, h, cs, nullptr);
        if (SUCCEEDED(hr) && ii.hbmMask) hr = hbitmap_bits(ii.hbmMask, 32, mask, mw, mh, ms, nullptr);
        delobj_fn del = GDI_API("gdi32", "DeleteObject", delobj_fn);
        if (ii.hbmColor) del(ii.hbmColor);
        if (ii.hbmMask) del(ii.hbmMask);
        if (FAILED(hr)) return hr == E_OUTOFMEMORY ? E_OUTOFMEMORY : E_FAIL;
        wic_buf out;
        if (ii.hbmColor) {
            if (!out.alloc(color.n)) return E_OUTOFMEMORY;
            memcpy(out.p, color.p, color.n);
            bool has_alpha = false;
            for (size_t i = 3; i < out.n; i += 4) if (out.p[i]) { has_alpha = true; break; }
            if (!has_alpha)
                for (UINT y = 0; y < h; y++)
                    for (UINT x = 0; x < w; x++)
                        out.p[((size_t)y * w + x) * 4 + 3] = (mask.p && y < mh && x < mw && mask.p[((size_t)y * mw + x) * 4]) ? 0 : 255;
        } else {
            /* monochrome icon: the mask bitmap holds the AND mask above the XOR mask */
            w = mw; h = mh / 2;
            size_t obytes = 0;
            if (!mask.p || !w || !h || !wic_alloc_size(w, h, 4, &obytes) || !tt::can_alloc_hw(obytes) || !out.alloc(obytes))
                return !w || !h ? E_FAIL : E_OUTOFMEMORY;
            for (UINT y = 0; y < h; y++)
                for (UINT x = 0; x < w; x++) {
                    bool andb = mask.p[((size_t)y * w + x) * 4] != 0, xorb = mask.p[((size_t)(y + h) * w + x) * 4] != 0;
                    BYTE *p = &out.p[((size_t)y * w + x) * 4];
                    if (!andb) { p[0] = p[1] = p[2] = xorb ? 255 : 0; p[3] = 255; }
                    else if (xorb) p[3] = 255;   /* inverted pixels show as black */
                }
        }
        return wic_create_bitmap_mem(w, h, GUID_WICPixelFormat32bppBGRA, w * 4, out.p, out.n, b);
    }
    HRESULT WINAPI CreateComponentEnumerator(DWORD types, DWORD opt, IEnumUnknown_ **e) override
    {
        (void)opt;
        if (!tt_probe_out_ptr((void **)e)) return E_INVALIDARG;
        std::vector<tt::IUnknown *> items;
        auto push_item = [&](tt::IUnknown *u) -> bool {
            if (!tt::try_vec_grow(items, items.size() + 1)) {
                u->Release();
                for (auto *x : items) x->Release();
                return false;
            }
            items.push_back(u);
            return true;
        };
        size_t n;
        const wic_codec *list = wic_codecs(&n);
        for (size_t i = 0; i < n; i++) {
            const wic_codec *c = &list[i];
            if (!(types & (c->encoder ? WICEncoder : WICDecoder)) || (c->available && !c->available())) continue;
            IWICComponentInfo_ *info;
            if (wic_create_component_info(*c->clsid, &info) == S_OK && !push_item(info)) return E_OUTOFMEMORY;
        }
        if (types & WICPixelFormatConverter) {
            IWICComponentInfo_ *info;
            if (wic_create_component_info(CLSID_WICDefaultFormatConverter, &info) == S_OK && !push_item(info)) return E_OUTOFMEMORY;
        }
        if (types & (WICMetadataReader | WICMetadataWriter))
            wic_enum_metadata_handlers(types, items);
        if (types & WICPixelFormat) {
            const wic_pf *pfs = wic_pf_list(&n);
            for (size_t i = 1; i < n; i++) {
                IWICComponentInfo_ *info;
                if (wic_create_component_info(*pfs[i].guid, &info) == S_OK && !push_item(info)) return E_OUTOFMEMORY;
            }
        }
        return wic_create_enum_unknown(std::move(items), e);
    }
    HRESULT WINAPI CreateFastMetadataEncoderFromDecoder(IWICBitmapDecoder_ *d, IWICFastMetadataEncoder_ **e) override
    {
        if (!tt_probe_out_ptr((void **)e)) return E_INVALIDARG;
        if (!tt_probe_com_iface(d, 11, true)) return E_INVALIDARG;
        IWICMetadataQueryReader_ *qr = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = d->GetMetadataQueryReader(&qr); }
        if (FAILED(hr) || !qr) return FAILED(hr) ? hr : WINCODEC_ERR_UNSUPPORTEDOPERATION;
        tt::UnwindUndo qr_undo(qr, [](void *p) { tt::com_release_safe((IWICMetadataQueryReader_ *)p); });
        hr = wic_create_fast_meta_encoder_from_qr(qr, wic_decoder_backing_stream(d), e);
        qr_undo.end();
        tt::com_release_safe(qr);
        return hr;
    }
    HRESULT WINAPI CreateFastMetadataEncoderFromFrameDecode(IWICBitmapFrameDecode_ *f, IWICFastMetadataEncoder_ **e) override
    {
        if (!tt_probe_out_ptr((void **)e)) return E_INVALIDARG;
        if (!tt_probe_com_iface(f, 11, true)) return E_INVALIDARG;
        IWICMetadataQueryReader_ *qr = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = f->GetMetadataQueryReader(&qr); }
        if (FAILED(hr) || !qr) return FAILED(hr) ? hr : WINCODEC_ERR_UNSUPPORTEDOPERATION;
        tt::UnwindUndo qr_undo(qr, [](void *p) { tt::com_release_safe((IWICMetadataQueryReader_ *)p); });
        hr = wic_create_fast_meta_encoder_from_qr(qr, wic_frame_backing_stream(f), e);
        qr_undo.end();
        tt::com_release_safe(qr);
        return hr;
    }
    HRESULT WINAPI CreateQueryWriter(const GUID *fmt, const GUID *vendor, IWICMetadataQueryWriter_ **w) override
    {
        GUID g{}, vg{};
        if (!tt_probe_out_ptr((void **)w) || !fmt || !tt_peek_copy(&g, fmt, sizeof g)) return E_INVALIDARG;
        if (vendor && !tt_peek_copy(&vg, vendor, sizeof vg)) return E_INVALIDARG;
        /* Win11 26100 (S141-OPEN-7): CreateQueryWriter requires a metadata format GUID, not a container format GUID */
        if (g == GUID_ContainerFormatBmp || g == GUID_ContainerFormatPng || g == GUID_ContainerFormatIco ||
            g == GUID_ContainerFormatJpeg || g == GUID_ContainerFormatTiff || g == GUID_ContainerFormatGif ||
            g == GUID_ContainerFormatWmp || g == GUID_ContainerFormatDds)
            return WINCODEC_ERR_COMPONENTNOTFOUND;
        IWICMetadataQueryWriter_ *qw = nullptr;
        HRESULT hr = wic_create_query_writer_for_format(&g, vendor ? &vg : nullptr, &qw);
        if (SUCCEEDED(hr) && qw && !wic_poke_val(w, qw)) { qw->Release(); return E_INVALIDARG; }
        return hr;
    }
    HRESULT WINAPI CreateQueryWriterFromReader(IWICMetadataQueryReader_ *r, const GUID *vendor, IWICMetadataQueryWriter_ **w) override
    {
        return wic_create_query_writer_from_reader(r, vendor, w);
    }
    HRESULT WINAPI CreateMetadataReader(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **r) override
    {
        return wic_create_metadata_reader(fmt, vendor, opts, s, r);
    }
    HRESULT WINAPI CreateMetadataReaderFromContainer(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **r) override
    {
        return wic_create_metadata_reader_from_container(fmt, vendor, opts, s, r);
    }
    HRESULT WINAPI CreateMetadataWriter(const GUID *fmt, const GUID *vendor, DWORD opts, IWICMetadataWriter_ **w) override
    {
        return wic_create_metadata_writer(fmt, vendor, opts, w);
    }
    HRESULT WINAPI CreateMetadataWriterFromReader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **w) override
    {
        return wic_create_metadata_writer_from_reader(r, vendor, w);
    }
    HRESULT WINAPI CreateQueryReaderFromBlockReader(IWICMetadataBlockReader_ *br, IWICMetadataQueryReader_ **qr) override
    {
        return wic_query_reader_from_block_reader(br, qr);
    }
    HRESULT WINAPI CreateQueryWriterFromBlockWriter(IWICMetadataBlockWriter_ *bw, IWICMetadataQueryWriter_ **qw) override
    {
        return wic_query_writer_from_block_writer(bw, qw);
    }
    HRESULT WINAPI CreateEncoderPropertyBag(PROPBAG2_ *opts, UINT count, IPropertyBag2_ **bag) override
    {
        return wic_create_property_bag_from_pb2(opts, count, bag);
    }
};

HRESULT create_factory(const GUID &iid, void **out)
{
    if (!out || !wic_poke_null(out)) return E_POINTER;
    Factory *f = new (std::nothrow) Factory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
HRESULT create_converter_class(const GUID &iid, void **out)
{
    if (!out || !wic_poke_null(out)) return E_POINTER;
    Converter *c = new (std::nothrow) Converter(true);
    if (!c) return E_OUTOFMEMORY;
    HRESULT hr = c->QueryInterface(iid, out);
    c->Release();
    return hr;
}
}

bool wic_component_cache_warm() { return g_wic_cache_warm.load(std::memory_order_acquire); }
void wic_mark_cache_warm() { g_wic_cache_warm.store(true, std::memory_order_release); }

HRESULT wic_create_factory(IWICImagingFactory2_ **out) { return create_factory(IID_IWICImagingFactory2, (void **)out); }

TT_COM_CLASS(wic_factory, CLSID_WICImagingFactory, create_factory)
TT_COM_CLASS(wic_factory2, CLSID_WICImagingFactory2, create_factory)
TT_COM_CLASS(wic_converter, CLSID_WICDefaultFormatConverter, create_converter_class)
TT_COM_CLASS(wic_converter_hc, CLSID_WICFormatConverterHighColor, create_converter_class)

/* ===================================================================== exports */
static WINAPI HRESULT tt_WICCreateImagingFactory_Proxy(UINT sdk, IWICImagingFactory_ **out)
{
    if (!out) return E_INVALIDARG;
    if (sdk != 0x0236u /* WINCODEC_SDK_VERSION1 */ && sdk != 0x0237u /* WINCODEC_SDK_VERSION2 */)
        return (HRESULT)0x88982F0Bu /* WINCODEC_ERR_UNSUPPORTEDVERSION */;
    if (!wic_poke_null((void **)out)) return E_INVALIDARG;
    Factory *f = new (std::nothrow) Factory();
    if (!f) return E_OUTOFMEMORY;
    IWICImagingFactory_ *iface = f;
    if (!wic_poke_val(out, iface)) { f->Release(); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_WICConvertBitmapSource(const GUID *dst, IWICBitmapSource_ *src, IWICBitmapSource_ **out)
{
    if (!dst || !src || !out) {
        if (!dst && !src && !out) tt_set_last_error(0);
        return E_INVALIDARG;
    }
    if (!wic_poke_null((void **)out)) return E_INVALIDARG;
    GUID dst_g{};
    if (!tt_peek_copy(&dst_g, dst, sizeof(dst_g))) return E_INVALIDARG;
    if (!tt_probe_com_iface(src, 8, true)) return E_INVALIDARG;
    GUID g; HRESULT hr;
    { tt::AppCall app; hr = src->GetPixelFormat(&g); }
    if (FAILED(hr)) return hr;
    if (g == dst_g) {
        { tt::AppCall app; src->AddRef(); }
        if (!tt_poke(out, src)) { tt::com_release_safe(src); return E_INVALIDARG; }
        return S_OK;
    }
    IWICFormatConverter_ *c = nullptr;
    if (FAILED(hr = wic_create_converter(&c)) || !c) return FAILED(hr) ? hr : E_OUTOFMEMORY;
    tt::UnwindUndo c_undo(c, [](void *p) { ((IWICFormatConverter_ *)p)->Release(); });
    hr = c->Initialize(src, &dst_g, 0, nullptr, 0, WICBitmapPaletteTypeMedianCut);
    c_undo.end();
    if (FAILED(hr)) {
        c->Release();
        if (hr == WINCODEC_ERR_UNSUPPORTEDOPERATION || (hr == WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT && !wic_pf_find(dst_g)))
            return WINCODEC_ERR_COMPONENTNOTFOUND;
        return hr;
    }
    if (!tt_poke(out, static_cast<IWICBitmapSource_ *>(c))) { c->Release(); return E_INVALIDARG; }
    return S_OK;
}

typedef void *(WINAPI *mapview_fn)(HANDLE, DWORD, DWORD, DWORD, size_t);
static WINAPI HRESULT tt_WICCreateBitmapFromSectionEx(UINT w, UINT h, const GUID *fmt, HANDLE section, UINT stride, UINT offset,
                                                      DWORD access, IWICBitmap_ **out)
{
    if (!fmt || !out || !wic_poke_null((void **)out)) return E_INVALIDARG;
    tt_set_last_error(0);
    GUID fmt_g{};
    if (!tt_peek_copy(&fmt_g, fmt, sizeof(fmt_g))) return E_INVALIDARG;
    if (!section) return E_INVALIDARG;
    const wic_pf *pf = wic_pf_find(fmt_g);
    if (!pf || !pf->bpp) return WINCODEC_ERR_COMPONENTNOTFOUND;
    uint64_t rb = ((uint64_t)pf->bpp * w + 7) / 8;
    if (!w || !h) return E_INVALIDARG;
    if (!stride) {
        uint64_t s4 = (rb + 3) & ~(uint64_t)3;
        if (s4 > UINT_MAX) return WIC_E_OVERFLOW;
        stride = (UINT)s4;
    } else if (stride < rb) return E_INVALIDARG;
    static void *mv_slot_; mapview_fn const mv = (mapview_fn)tt_cached_builtin(&mv_slot_, "kernel32", "MapViewOfFile");
    /* map from the allocation-granularity boundary below offset */
    UINT base = offset & ~0xffffu, delta = offset - base;
    uint64_t len64 = 0;
    if (__builtin_mul_overflow((uint64_t)stride, (uint64_t)(h - 1), &len64) ||
        __builtin_add_overflow(len64, rb, &len64) ||
        __builtin_add_overflow(len64, (uint64_t)delta, &len64) || len64 > SIZE_MAX)
        return WIC_E_OVERFLOW;
    size_t len = (size_t)len64;
    DWORD acc = access == 1 /* WICSectionAccessLevelRead */ ? 4 /* FILE_MAP_READ */ : 6 /* FILE_MAP_READ|WRITE */;
    BYTE *view = (BYTE *)mv(section, acc, 0, base, len);
    if (!view) return WIC_HR_WIN32(tt_get_last_error());
    Bitmap *b = new (std::nothrow) Bitmap();
    if (!b) {
        typedef BOOL (WINAPI *unmap_fn)(void *);
        static void *um_slot_; unmap_fn const um = (unmap_fn)tt_cached_builtin(&um_slot_, "kernel32", "UnmapViewOfFile");
        if (um) um(view);
        return E_OUTOFMEMORY;
    }
    b->w = w; b->h = h; b->stride = stride; b->pf = pf; b->fmt = fmt_g; b->data = view + delta; b->view = view;
    IWICBitmap_ *iface = b;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) {
        b->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_WICCreateBitmapFromSection(UINT w, UINT h, const GUID *fmt, HANDLE section, UINT stride, UINT offset, IWICBitmap_ **out)
{
    return tt_WICCreateBitmapFromSectionEx(w, h, fmt, section, stride, offset, 3 /* read/write */, out);
}

static HRESULT wic_poke_mapped_str(const WCHAR *src, UINT len, UINT cch, WCHAR *name, UINT *actual)
{
    if (!name) {
        if (actual && !wic_poke_val(actual, len)) return E_INVALIDARG;
        return S_OK;
    }
    if (!cch) return E_INVALIDARG;
    if (cch < len) {
        size_t tot_bytes = 0, pbytes = 0;
        if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &tot_bytes) ||
            !tt::checked_mul((size_t)(cch - 1), sizeof(WCHAR), &pbytes) ||
            !tt_mem_writable(name, tot_bytes))
            return E_INVALIDARG;
        if (pbytes && !tt_poke_copy(name, src, pbytes)) return E_INVALIDARG;
        WCHAR nul = 0;
        if (!tt_poke_copy(name + (cch - 1), &nul, sizeof(nul))) return E_INVALIDARG;
        return WIC_HR_WIN32(122);
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
    if (!tt_mem_writable(name, bytes) || (actual && !tt_mem_writable(actual, sizeof(*actual))))
        return E_INVALIDARG;
    if (!tt_poke_copy(name, src, bytes)) return E_INVALIDARG;
    if (actual && !wic_poke_val(actual, len)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_WICMapGuidToShortName(const GUID *g, UINT cch, WCHAR *name, UINT *actual)
{
    if (!g || (name && !cch)) return E_INVALIDARG;
    GUID gd{};
    if (!tt_peek_copy(&gd, g, sizeof(gd))) return E_INVALIDARG;
    UINT need = 0;
    HRESULT hr = wic_guid_to_short_name(gd, 0, nullptr, &need);
    if (FAILED(hr)) return hr;
    if (!name) {
        if (actual && !wic_poke_val(actual, need)) return E_INVALIDARG;
        return S_OK;
    }
    WCHAR sbo[64];
    std::vector<WCHAR> dyn;
    WCHAR *buf = sbo;
    UINT cap = 64;
    if (need > cap) {
        if (!tt::try_vec_grow(dyn, need)) return E_OUTOFMEMORY;
        dyn.resize(need, 0);
        buf = dyn.data();
        cap = need;
    }
    UINT act = 0;
    hr = wic_guid_to_short_name(gd, cap, buf, &act);
    if (FAILED(hr)) return hr;
    return wic_poke_mapped_str(buf, act, cch, name, actual);
}
static WINAPI HRESULT tt_WICMapShortNameToGuid(const WCHAR *name, GUID *g)
{
    if (!name || !g) return E_INVALIDARG;
    std::u16string s;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    GUID out{};
    if (!wic_short_name_to_guid((const WCHAR *)s.c_str(), s.size(), &out)) return WINCODEC_ERR_PROPERTYNOTFOUND;
    return wic_poke_bytes(g, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_WICMapSchemaToName(const GUID *fmt, const WCHAR *schema, UINT cch, WCHAR *name, UINT *actual)
{
    if (!fmt || !schema || !actual || (name && !cch)) return E_INVALIDARG;
    GUID gd{};
    if (!tt_peek_copy(&gd, fmt, sizeof(gd))) return E_INVALIDARG;
    std::u16string s;
    bool oom = false;
    if (!tt_peek_guest_wstr(schema, s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    UINT need = 0;
    HRESULT hr = wic_map_schema_to_name(&gd, (const WCHAR *)s.c_str(), 0, nullptr, &need);
    if (FAILED(hr)) return hr;
    if (!name) return wic_poke_val(actual, need) ? S_OK : E_INVALIDARG;
    WCHAR sbo[64];
    std::vector<WCHAR> dyn;
    WCHAR *buf = sbo;
    UINT cap = 64;
    if (need > cap) {
        if (!tt::try_vec_grow(dyn, need)) return E_OUTOFMEMORY;
        dyn.resize(need, 0);
        buf = dyn.data();
        cap = need;
    }
    UINT act = 0;
    hr = wic_map_schema_to_name(&gd, (const WCHAR *)s.c_str(), cap, buf, &act);
    if (FAILED(hr)) return hr;
    return wic_poke_mapped_str(buf, act, cch, name, actual);
}
static const GUID IID_IPersistStream_WIC = { 0x00000109, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static HRESULT wic_query_persist_stream(tt::IUnknown *w, IWICPersistStream_ **out, bool *is_wic_ps)
{
    *out = nullptr;
    *is_wic_ps = false;
    GUID iid = IID_IWICPersistStream;
    HRESULT hr;
    { asm volatile("" : "+m"(iid)); tt::AppCall app; hr = w->QueryInterface(iid, (void **)out); }
    if (SUCCEEDED(hr) && *out) { *is_wic_ps = true; return S_OK; }
    iid = IID_IPersistStream_WIC;
    { asm volatile("" : "+m"(iid)); tt::AppCall app; hr = w->QueryInterface(iid, (void **)out); }
    if (SUCCEEDED(hr) && *out) return S_OK;
    return WINCODEC_ERR_UNSUPPORTEDOPERATION;
}

static bool wic_writer_header(const GUID &container, tt::IUnknown *w, IWICPersistStream_ *ps, BYTE out[64], UINT *out_len)
{
    *out_len = 0;
    IWICMetadataWriter_ *mw = nullptr;
    GUID iid = IID_IWICMetadataWriter;
    HRESULT hr;
    { asm volatile("" : "+m"(iid)); tt::AppCall app; hr = w->QueryInterface(iid, (void **)&mw); }
    if (FAILED(hr) || !mw) return false;
    tt::UnwindUndo mw_undo(mw, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((IWICMetadataWriter_ *)p); });
    tt::IUnknown *hi = nullptr;
    if (tt_probe_com_slots(mw, { 4 })) {
        tt::AppCall app;
        hr = mw->GetMetadataHandlerInfo((void **)&hi);
    } else {
        hr = E_FAIL;
    }
    tt::UnwindUndo hi_early(hi, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); });
    mw_undo.end();
    tt::com_release_safe(mw);
    hi_early.end();
    if (FAILED(hr) && hi) { tt::com_release_safe(hi); hi = nullptr; }
    if ((FAILED(hr) || !hi) && ps && tt_probe_com_slots(ps, { 3 })) {
        GUID clsid = {};
        HRESULT chr;
        { tt::AppCall app; chr = ps->GetClassID(&clsid); }
        if (SUCCEEDED(chr)) {
            IWICComponentInfo_ *ci = nullptr;
            if (SUCCEEDED(wic_create_component_info(clsid, &ci)) && ci) hi = ci;
        }
    }
    if (!hi) return false;
    if (!tt_probe_com_slots(hi, { 0 })) return false;
    tt::UnwindUndo hi_undo(hi, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); });
    IWICMetadataWriterInfo_ *wi = nullptr;
    iid = IID_IWICMetadataWriterInfo;
    { asm volatile("" : "+m"(iid)); tt::AppCall app; hr = hi->QueryInterface(iid, (void **)&wi); }
    tt::UnwindUndo wi_undo(wi, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((IWICMetadataWriterInfo_ *)p); });
    hi_undo.end();
    tt::com_release_safe(hi);
    if (FAILED(hr) || !wi) { wi_undo.end(); if (wi) tt::com_release_safe(wi); return false; }
    if (!tt_probe_com_slots(wi, { 18 })) { wi_undo.end(); tt::com_release_safe(wi); return false; }
    UINT need = 0;
    { tt::AppCall app; hr = wi->GetHeader(&container, 0, nullptr, &need); }
    if (FAILED(hr) || need < sizeof(WICMetadataHeader) || !tt::can_alloc_hw(need)) {
        wi_undo.end();
        tt::com_release_safe(wi);
        return false;
    }
    BYTE *gbuf = (BYTE *)tt_heap_alloc(need, true);
    if (!gbuf) { wi_undo.end(); tt::com_release_safe(wi); return false; }
    tt::UnwindUndo gb_undo(gbuf, tt_heap_free);
    UINT got = 0;
    { tt::AppCall app; hr = wi->GetHeader(&container, need, (WICMetadataHeader *)gbuf, &got); }
    bool ok = false;
    if (SUCCEEDED(hr)) {
        WICMetadataHeader hdr{};
        memcpy(&hdr, gbuf, sizeof(hdr));
        if (hdr.Length > 0 && hdr.Length <= 64u && hdr.Header && tt_peek_copy(out, hdr.Header, hdr.Length)) {
            *out_len = (UINT)hdr.Length;
            ok = true;
        }
    }
    gb_undo.end();
    tt_heap_free(gbuf);
    wi_undo.end();
    tt::com_release_safe(wi);
    return ok;
}

static WINAPI HRESULT tt_WICGetMetadataContentSize(const GUID *fmt, tt::IUnknown *w, uint64_t *size)
{
    GUID container{};
    if (!fmt || !tt_peek_copy(&container, fmt, sizeof container) || !size || !tt_mem_writable(size, sizeof(*size))) return E_INVALIDARG;
    if (!tt_probe_com_iface(w, 3, true)) return E_INVALIDARG;
    IWICPersistStream_ *ps = nullptr;
    bool is_wic_ps = false;
    HRESULT hr = wic_query_persist_stream(w, &ps, &is_wic_ps);
    if (FAILED(hr) || !ps) return hr;
    tt::UnwindUndo ps_undo(ps, [](void *p) { tt::com_release_safe((IWICPersistStream_ *)p); });
    uint64_t sz = 0;
    if (!tt_probe_com_slots(ps, { 7 })) { ps_undo.end(); tt::com_release_safe(ps); return E_INVALIDARG; }
    { tt::AppCall app; hr = ps->GetSizeMax(&sz); }
    if (SUCCEEDED(hr)) {
        BYTE hdr[64];
        UINT hdr_len = 0;
        if (wic_writer_header(container, w, ps, hdr, &hdr_len)) {
            if (sz > UINT64_MAX - hdr_len) {
                ps_undo.end();
                tt::com_release_safe(ps);
                return WIC_E_OVERFLOW;
            }
            sz += hdr_len;
        }
    }
    ps_undo.end();
    tt::com_release_safe(ps);
    if (FAILED(hr)) return hr;
    if (!tt_poke_copy(size, &sz, sizeof sz)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_WICMatchMetadataContent(const GUID *fmt, const GUID *vendor, IStream_ *s, GUID *out)
{
    GUID container{}, vend{};
    if (!fmt || !tt_peek_copy(&container, fmt, sizeof container) || !out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    bool has_vendor = false;
    if (vendor) {
        if (!tt_peek_copy(&vend, vendor, sizeof vend)) return E_INVALIDARG;
        static const GUID zero_g = {};
        has_vendor = (vend != zero_g);
    }
    if (!tt_probe_com_slots(s, { 3, 5 })) return E_INVALIDARG;
    auto *items = new (std::nothrow) std::vector<tt::IUnknown *>();
    if (!items) return E_OUTOFMEMORY;
    tt::UnwindUndo items_undo(items, [](void *p) {
        auto *v = static_cast<std::vector<tt::IUnknown *> *>(p);
        for (tt::IUnknown *u : *v) u->Release();
        delete v;
    });
    uint64_t saved = 0;
    (void)tt_istream_seek(s, 0, 1, &saved, true);
    wic_enum_metadata_handlers(WICMetadataReader, *items);
    GUID found = {};
    bool matched = false;
    {
        tt::CallRefs refs;
        for (int pass = has_vendor ? 0 : 1; pass < 2 && !matched; pass++) {
            for (tt::IUnknown *u : *items) {
                IWICMetadataReaderInfo_ *ri = nullptr;
                GUID iid = IID_IWICMetadataReaderInfo;
                if (FAILED(u->QueryInterface(iid, (void **)&ri)) || !ri) continue;
                refs.hold(ri);
                if (pass == 0) {
                    GUID vg = {};
                    if (FAILED(ri->GetVendorGUID(&vg)) || vg != vend) { refs.undo(ri); continue; }
                }
                (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
                BOOL ok = FALSE;
                HRESULT hr = ri->MatchesPattern(&container, s, &ok);
                if (SUCCEEDED(hr) && ok) {
                    if (SUCCEEDED(ri->GetMetadataFormat(&found))) matched = true;
                }
                refs.undo(ri);
                if (matched) break;
            }
        }
    }
    items_undo.end();
    for (tt::IUnknown *u : *items) u->Release();
    delete items;
    (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
    if (!matched) {
        GUID z = {};
        (void)tt_poke_copy(out, &z, sizeof z);
        return WINCODEC_ERR_COMPONENTNOTFOUND;
    }
    return tt_poke_copy(out, &found, sizeof found) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_WICSerializeMetadataContent(const GUID *fmt, tt::IUnknown *w, DWORD opt, IStream_ *s)
{
    GUID container{};
    if (!fmt || !tt_peek_copy(&container, fmt, sizeof container)) return E_INVALIDARG;
    if (!tt_probe_com_iface(w, 3, true) || !tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
    IWICPersistStream_ *ps = nullptr;
    bool is_wic_ps = false;
    HRESULT hr = wic_query_persist_stream(w, &ps, &is_wic_ps);
    if (FAILED(hr) || !ps) return hr;
    tt::UnwindUndo ps_undo(ps, [](void *p) { tt::com_release_safe((IWICPersistStream_ *)p); });
    if (!tt_probe_com_slots(ps, { is_wic_ps ? 9u : 6u })) { ps_undo.end(); tt::com_release_safe(ps); return E_INVALIDARG; }
    BYTE hdr[64];
    UINT hdr_len = 0;
    if (wic_writer_header(container, w, ps, hdr, &hdr_len) && hdr_len > 0) {
        if (container == GUID_ContainerFormatPng && hdr_len == 8u) {
            if (!tt_probe_com_slots(ps, { 7 })) { ps_undo.end(); tt::com_release_safe(ps); return E_INVALIDARG; }
            uint64_t csz = 0;
            { tt::AppCall app; hr = ps->GetSizeMax(&csz); }
            if (FAILED(hr)) { ps_undo.end(); tt::com_release_safe(ps); return hr; }
            if (csz > UINT32_MAX) { ps_undo.end(); tt::com_release_safe(ps); return WIC_E_OVERFLOW; }
            uint32_t clen = (uint32_t)csz;
            hdr[0] = (BYTE)(clen >> 24);
            hdr[1] = (BYTE)(clen >> 16);
            hdr[2] = (BYTE)(clen >> 8);
            hdr[3] = (BYTE)clen;
        }
        hr = tt_istream_write_exact(s, hdr, hdr_len, nullptr, WINCODEC_ERR_STREAMWRITE, false, true);
        if (FAILED(hr)) { ps_undo.end(); tt::com_release_safe(ps); return hr; }
    }
    if (is_wic_ps) {
        { tt::AppCall app; hr = ps->SaveEx(s, opt, TRUE); }
    } else {
        { tt::AppCall app; hr = ps->Save(s, TRUE); }
    }
    ps_undo.end();
    tt::com_release_safe(ps);
    return hr;
}
static WINAPI HRESULT tt_WICSetEncoderFormat_Proxy(IWICBitmapSource_ *src, IWICPalette_ *pal, IWICBitmapFrameEncode_ *frame, IWICBitmapSource_ **out)
{
    if (!out || !wic_poke_null((void **)out) || !tt_probe_com_iface(src, 8, true) || !tt_probe_com_iface(frame, 9, true) || (pal && !tt_probe_com_iface(pal, 10, true))) return E_INVALIDARG;
    GUID g; HRESULT hr;
    { tt::AppCall app; hr = src->GetPixelFormat(&g); }
    if (FAILED(hr)) return hr;
    GUID want = g;
    { tt::AppCall app; hr = frame->SetPixelFormat(&want); }
    if (FAILED(hr)) return hr;
    if (pal) { tt::AppCall app; frame->SetPalette(pal); }
    return tt_WICConvertBitmapSource(&want, src, out);
}

static WINAPI HRESULT tt_wic_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_dll_get_class_object(clsid, iid, out);
}
static WINAPI HRESULT tt_wic_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_wic_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_wic_DllFreeCodecResources(void) { return S_OK; }

/* IWIC*_Proxy and windowscodecsext exports live in src/wic_proxy.cpp */
TT_EXPORTS("windowscodecs", windowscodecs,
    TT_X(WICCreateImagingFactory_Proxy), TT_X(WICConvertBitmapSource), TT_X(WICCreateBitmapFromSection), TT_X(WICCreateBitmapFromSectionEx),
    TT_X(WICMapGuidToShortName), TT_X(WICMapShortNameToGuid), TT_X(WICMapSchemaToName), TT_X(WICGetMetadataContentSize),
    TT_X(WICMatchMetadataContent), TT_X(WICSerializeMetadataContent), TT_X(WICSetEncoderFormat_Proxy),
    { "DllGetClassObject", (void *)tt_wic_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_wic_DllCanUnloadNow },
    { "DllFreeCodecResources", (void *)tt_wic_DllFreeCodecResources },
    { "DllRegisterServer", (void *)tt_wic_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_wic_DllRegisterServer })
