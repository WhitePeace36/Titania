/*
 * Media Foundation platform (mfplat.dll): MFStartup/MFShutdown, attribute stores, media types (and
 * WAVEFORMATEX conversion), memory buffers, samples, async results and work items, event queues and
 * media events, MFT registration in the registry, the legacy IMediaBuffer wrapper; propsys's
 * PropVariantTo* conversions. The source reader (mfreadwrite) is src/mfreader.cpp.
 *
 * Work items run on threads from the thread pool (Windows threads), as MF's standard queues do; private
 * queues serialise their items on it (see "work queues allocated by the application").
 */
#include "mf.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define MFPLAT_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "mf_d3d.h"
#include "rtworkq.h"
#include "istream.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/istream_read.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <deque>
#include <math.h>
#include <memory>
#include <new>
#include <string>
#include <vector>

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);   /* process.cpp: skips DLL_THREAD_ATTACH/DETACH */


/* ================================================================== startup */

static pthread_mutex_t g_mf_sock_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<uint8_t> g_mf_sock_stack;
static uint32_t g_mf_sock_refs = 0;

bool tt_mf_started(void) { return tt_rtwq_started(); }
bool tt_mf_sockets_started(void)
{
    if (!tt_rtwq_started()) return false;
    tt::SysvScopedLock l(g_mf_sock_lock);
    return g_mf_sock_refs > 0;
}
static WINAPI HRESULT tt_MFStartup(ULONG version, DWORD flags)
{
    if ((version >> 16) > 2) return MF_E_BAD_STARTUP_VERSION;
    HRESULT hr = tt_rtwq_startup();
    if (hr >= 0) {
        bool sock = !(flags & 1u /* MFSTARTUP_NOSOCKET */);
        bool oom = false;
        {
            tt::SysvScopedLock l(g_mf_sock_lock);
            if (!tt::try_vec_grow(g_mf_sock_stack, g_mf_sock_stack.size() + 1)) {
                oom = true;
            } else {
                g_mf_sock_stack.push_back(sock ? 1u : 0u);
                if (sock) g_mf_sock_refs++;
            }
        }
        if (oom) {
            tt_rtwq_shutdown();
            return E_OUTOFMEMORY;
        }
    }
    return hr;
}
static WINAPI HRESULT tt_MFShutdown(void)
{
    HRESULT hr = tt_rtwq_shutdown();
    if (hr >= 0) {
        tt::SysvScopedLock l(g_mf_sock_lock);
        if (!g_mf_sock_stack.empty()) {
            bool sock = g_mf_sock_stack.back() != 0;
            g_mf_sock_stack.pop_back();
            if (sock && g_mf_sock_refs > 0) g_mf_sock_refs--;
        }
        if (!tt_rtwq_started()) {
            g_mf_sock_stack.clear();
            g_mf_sock_refs = 0;
        }
    }
    return hr;
}
static WINAPI HRESULT tt_MFLockPlatform(void) { return tt_rtwq_lock_platform(); }
static WINAPI HRESULT tt_MFUnlockPlatform(void) { return tt_rtwq_unlock_platform(); }

[[gnu::noinline, gnu::cold]] static WINAPI HRESULT tt_mf_attr_lock_slow(tt::CallMutex *m)
{
    m->lock_blocking();
    return S_OK;
}
extern "C" [[gnu::noinline, gnu::no_stack_protector]] WINAPI HRESULT tt_mf_attr_lock(tt::CallMutex *m)
{
    uint64_t self = tt_cur_fiber_id;
    if (__builtin_expect(self != 0, 1)) {
        if (__builtin_expect(m->owner.load(std::memory_order_relaxed) == self, 0)) {
            m->depth++;
            return S_OK;
        }
        uint32_t c = 0;
        if (__builtin_expect(m->state.load(std::memory_order_relaxed) == 0 &&
                             m->state.compare_exchange_strong(c, 1, std::memory_order_acquire, std::memory_order_relaxed), 1)) {
            m->owner.store(self, std::memory_order_relaxed);
            m->depth = 1;
            return S_OK;
        }
    }
    return tt_mf_attr_lock_slow(m);
}
extern "C" [[gnu::noinline, gnu::no_stack_protector]] WINAPI HRESULT tt_mf_attr_unlock(tt::CallMutex *m)
{
    if (__builtin_expect(m->owned_by_self(), 1)) m->unlock();
    return S_OK;
}

/* ================================================================== attributes */

#include "mf_attr.h"
#include "com_server.h"
using namespace tt_mfattr;

namespace {

static inline WINAPI TT_NOSP HRESULT mf_get_guid(IMFAttributes_ *a, const GUID &k, GUID *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetGUID(sg, out);
}
static inline WINAPI TT_NOSP HRESULT mf_get_u32(IMFAttributes_ *a, const GUID &k, UINT *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT32(sg, out);
}
static inline WINAPI TT_NOSP HRESULT mf_get_blob_size(IMFAttributes_ *a, const GUID &k, UINT *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetBlobSize(sg, out);
}
static inline WINAPI TT_NOSP HRESULT mf_get_blob(IMFAttributes_ *a, const GUID &k, BYTE *buf, UINT sz, UINT *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetBlob(sg, buf, sz, out);
}
static inline WINAPI TT_NOSP HRESULT mf_set_guid(IMFAttributes_ *a, const GUID &k, const GUID &v)
{
    tt::StackGuid sk(k);
    if (!sk) return E_OUTOFMEMORY;
    tt::StackGuid sv(v);
    if (!sv) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetGUID(sk, sv);
}
static inline WINAPI TT_NOSP HRESULT mf_set_u32(IMFAttributes_ *a, const GUID &k, UINT v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetUINT32(sg, v);
}
static inline WINAPI TT_NOSP HRESULT mf_set_blob(IMFAttributes_ *a, const GUID &k, const BYTE *buf, UINT sz)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetBlob(sg, buf, sz);
}

class AttributeStore final : public Attributes<AttributeStore, IMFAttributes_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes }); }
};

class MediaType final : public Attributes<MediaType, IMFFormatMediaType_> {
    /* GetFormat results stay valid until the type is released: a pointer handed out is never freed
       while the type lives; an unchanged format returns the same block */
    std::vector<std::pair<void *, UINT>> formats_;
    LONG mt_refs_ = 1;
public:
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<MediaType *>(p);
        if (!self) return;
        if (tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy_cb, false, true);
        while (!self->formats_.empty()) {
            void *ptr = self->formats_.back().first;
            self->formats_.pop_back();
            tt_CoTaskMemFree(ptr);
        }
        while (!self->items_.empty()) {
            auto it = std::move(self->items_.back());
            self->items_.pop_back();
            (void)it;
        }
        cont.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(MediaType *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&mt_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&mt_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~MediaType() = default;
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_format_cold(MediaType *self, bool is_video, void **out)
    {
        GUID major;
        if (self->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || !(major == (is_video ? MFMediaType_Video : MFMediaType_Audio)))
            return E_NOINTERFACE;
        self->AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFFormatMediaType_ *>(self), static_cast<IMFFormatMediaType_ *>(self));
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (__builtin_expect(g == IID_IMFVideoMediaType || g == IID_IMFAudioMediaType, 0))
            return qi_format_cold(this, g == IID_IMFVideoMediaType, out);
        return qi(g, out, { &IID_IMFAttributes, &IID_IMFMediaType });
    }
    const void *WINAPI GetFormat() override;
    HRESULT WINAPI GetVideoRepresentation(GUID, void **out, LONG) override { if (out && !tt::com_clear(out)) return E_POINTER; return MF_E_UNSUPPORTED_REPRESENTATION; }
    HRESULT WINAPI GetMajorType(GUID *major) override { if (!major) return E_POINTER; return GetGUID(MF_MT_MAJOR_TYPE, major); }
    HRESULT WINAPI __attribute__((no_stack_protector)) IsCompressedFormat(BOOL *compressed) override
    {
        if (!compressed) return E_POINTER;
        UINT v = 0;
        BOOL c = !(GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &v) >= 0 && v);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(compressed), (uint32_t)c) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsEqual(IMFMediaType_ *other, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        GUID a, b;
        if (GetGUID(MF_MT_MAJOR_TYPE, &a) < 0) {   /* Win11 26100: missing major type -> E_INVALIDARG, *flags = 0 */
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), 0)) return E_POINTER;
            return E_INVALIDARG;
        }
        if (!other) return E_POINTER;   /* Windows faults here */
        if (!tt_probe_com_iface(other, 32, true)) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), 0)) return E_POINTER;
        DWORD f = 0;
        HRESULT ghr = mf_get_guid(other, MF_MT_MAJOR_TYPE, &b);
        if (ghr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (ghr < 0) return E_INVALIDARG;
        if (guid_eq(a, b)) f |= 1;   /* MF_MEDIATYPE_EQUAL_MAJOR_TYPES */
        bool sa = GetGUID(MF_MT_SUBTYPE, &a) >= 0;
        HRESULT shr = mf_get_guid(other, MF_MT_SUBTYPE, &b);
        if (shr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        bool sb = shr >= 0;
        if (sa == sb && (!sa || guid_eq(a, b))) f |= 2;   /* FORMAT_TYPES */
        /* format data: the items (except major/subtype/user-data/independence) of one type are a subset of the other's */
        auto data_match = [&](IMFAttributes_ *x, IMFAttributes_ *y) {
            UINT n = 0;
            { tt::AppCall app; x->GetCount(&n); }
            for (UINT i = 0; i < n; i++) {
                GUID k; PROPVARIANT pv = {}; BOOL eq = FALSE;
                { tt::AppCall app; x->GetItemByIndex(i, &k, &pv); }
                if (!guid_eq(k, MF_MT_MAJOR_TYPE) && !guid_eq(k, MF_MT_SUBTYPE) &&
                    !guid_eq(k, MF_MT_USER_DATA) && !guid_eq(k, MF_MT_ALL_SAMPLES_INDEPENDENT))
                { tt::AppCall app; y->CompareItem(k, pv, &eq); }
                else eq = TRUE;
                tt_PropVariantClear(&pv);
                if (!eq) return false;
            }
            return true;
        };
        if ((f & 1) && (!sa || !sb || guid_eq(a, b)) && (data_match(this, other) || data_match(other, this))) f |= 4;   /* FORMAT_DATA */
        UINT la = 0, lb = 0;
        bool ua = GetBlobSize(MF_MT_USER_DATA, &la) >= 0;
        HRESULT uhr = mf_get_blob_size(other, MF_MT_USER_DATA, &lb);
        if (uhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        bool ub = uhr >= 0;
        if (ua == ub) {
            bool same = !ua;
            if (ua && la == lb) {
                BYTE *x = (BYTE *)tt_heap_alloc(la ? la : 1, false);
                BYTE *y = x ? (BYTE *)tt_heap_alloc(lb ? lb : 1, false) : nullptr;
                if (!x || !y) { tt_heap_free(x); tt_heap_free(y); return E_OUTOFMEMORY; }
                tt::UnwindUndo x_undo(x, tt_heap_free, false);
                tt::UnwindUndo y_undo(y, tt_heap_free, false);
                GetBlob(MF_MT_USER_DATA, x, la, nullptr);
                HRESULT bhr = mf_get_blob(other, MF_MT_USER_DATA, y, lb, nullptr);
                same = bhr >= 0 && !memcmp(x, y, la);
                y_undo.end();
                x_undo.end();
                tt_heap_free(y);
                tt_heap_free(x);
                if (bhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            }
            if (same) f |= 8;   /* FORMAT_USER_DATA */
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), f)) return E_POINTER;
        return f == 15 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetRepresentation(GUID rep, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        static const GUID AM_MEDIA_TYPE_REP = { 0xe2e42ad2, 0x132c, 0x491e, { 0xa2, 0x68, 0x3c, 0x7c, 0x2d, 0xca, 0x18, 0x1f } };
        static const GUID FMT_VideoInfo     = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
        static const GUID FMT_WaveFormatEx  = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
        static const GUID FMT_VideoInfo2    = { 0xf72a76a0, 0xeb0a, 0x11d0, { 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba } };
        bool is_am = guid_eq(rep, AM_MEDIA_TYPE_REP);
        bool is_vi = guid_eq(rep, FMT_VideoInfo);
        bool is_vi2 = guid_eq(rep, FMT_VideoInfo2);
        if (!is_am && !is_vi && !is_vi2) return MF_E_UNSUPPORTED_REPRESENTATION;
        GUID major = {}, sub = {};
        if (GetGUID(MF_MT_MAJOR_TYPE, &major) < 0) return MF_E_ATTRIBUTENOTFOUND;
        if (GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_ATTRIBUTENOTFOUND;
        bool is_audio = guid_eq(major, MFMediaType_Audio);
        bool is_video = guid_eq(major, MFMediaType_Video);
        if ((is_vi || is_vi2) && !is_video) return E_INVALIDARG;
        if (!is_audio && !is_video) return MF_E_UNSUPPORTED_REPRESENTATION;
        /* direct tt_CoTaskMemAlloc / tt_CoTaskMemFree */
        struct AM_MEDIA_TYPE_rep {
            GUID majortype, subtype;
            BOOL bFixedSizeSamples, bTemporalCompression;
            ULONG lSampleSize;
            GUID formattype;
            tt::IUnknown *pUnk;
            ULONG cbFormat;
            BYTE *pbFormat;
        };
        AM_MEDIA_TYPE_rep *am = (AM_MEDIA_TYPE_rep *)tt_CoTaskMemAlloc(sizeof(*am));
        if (!am) return E_OUTOFMEMORY;
        memset(am, 0, sizeof(*am));
        am->majortype = major;
        am->subtype = sub;
        UINT32 u = 0;
        if (GetUINT32(MF_MT_FIXED_SIZE_SAMPLES, &u) >= 0) am->bFixedSizeSamples = u ? TRUE : FALSE;
        else am->bFixedSizeSamples = TRUE;
        if (GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &u) >= 0) am->bTemporalCompression = u ? FALSE : TRUE;
        if (GetUINT32(MF_MT_SAMPLE_SIZE, &u) >= 0) am->lSampleSize = u;
        if (is_audio) {
            am->formattype = FMT_WaveFormatEx;
            struct [[gnu::packed]] WFX_rep { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
            static_assert(sizeof(WFX_rep) == 18);
            WFX_rep *wfx = (WFX_rep *)tt_CoTaskMemAlloc(sizeof(*wfx));
            if (!wfx) { tt_CoTaskMemFree(am); return E_OUTOFMEMORY; }
            memset(wfx, 0, sizeof(*wfx));
            wfx->wFormatTag = (WORD)sub.d1;
            if (GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &u) >= 0) wfx->nChannels = (WORD)u;
            if (GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &u) >= 0) wfx->nSamplesPerSec = u;
            if (GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &u) >= 0) wfx->nAvgBytesPerSec = u;
            if (GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &u) >= 0) wfx->nBlockAlign = (WORD)u;
            if (GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &u) >= 0) wfx->wBitsPerSample = (WORD)u;
            am->cbFormat = sizeof(*wfx);
            am->pbFormat = (BYTE *)wfx;
        } else {
            /* DirectShow AM_MEDIA_TYPE uses MEDIASUBTYPE_RGB* for uncompressed RGB */
            static const GUID DS_RGB32  = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID DS_ARGB32 = { 0x773c9ac0, 0x3274, 0x11d0, { 0xb7, 0x24, 0x00, 0xaa, 0x00, 0x6c, 0x1a, 0x01 } };
            static const GUID DS_RGB24  = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID DS_RGB565 = { 0xe436eb7b, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID DS_RGB555 = { 0xe436eb7c, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID DS_RGB8   = { 0xe436eb7a, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID MF_RGB565 = { 23, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            static const GUID MF_RGB555 = { 24, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            static const GUID MF_RGB8   = { 41, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            if (guid_eq(sub, MFVideoFormat_RGB32)) am->subtype = DS_RGB32;
            else if (guid_eq(sub, MFVideoFormat_ARGB32)) am->subtype = DS_ARGB32;
            else if (guid_eq(sub, MFVideoFormat_RGB24)) am->subtype = DS_RGB24;
            else if (guid_eq(sub, MF_RGB565)) am->subtype = DS_RGB565;
            else if (guid_eq(sub, MF_RGB555)) am->subtype = DS_RGB555;
            else if (guid_eq(sub, MF_RGB8)) am->subtype = DS_RGB8;
            struct VIH_rep { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER_ bmiHeader; };
            struct VIH2_rep { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; DWORD dwInterlaceFlags, dwCopyProtectFlags, dwPictAspectRatioX, dwPictAspectRatioY, dwControlFlags, dwReserved2; BITMAPINFOHEADER_ bmiHeader; };
            am->formattype = is_vi2 ? FMT_VideoInfo2 : FMT_VideoInfo;
            ULONG cb = is_vi2 ? (ULONG)sizeof(VIH2_rep) : (ULONG)sizeof(VIH_rep);
            BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(cb);
            if (!buf) { tt_CoTaskMemFree(am); return E_OUTOFMEMORY; }
            memset(buf, 0, cb);
            ULONGLONG fs = 0, fr = 0;
            LONG w = 0, h = 0;
            if (GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { w = (LONG)(fs >> 32); h = (LONG)(UINT32)fs; }
            LONGLONG atpf = 0;
            if (GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (fr >> 32) > 0 && (UINT32)fr > 0)
                atpf = (LONGLONG)((10000000ULL * (UINT32)fr) / (fr >> 32));
            DWORD br = 0, ber = 0;
            GetUINT32(MF_MT_AVG_BITRATE, &br);
            GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &ber);
            BITMAPINFOHEADER_ *bih = is_vi2 ? &((VIH2_rep *)buf)->bmiHeader : &((VIH_rep *)buf)->bmiHeader;
            if (is_vi2) {
                VIH2_rep *v = (VIH2_rep *)buf;
                v->rcSource = { 0, 0, w, h }; v->rcTarget = { 0, 0, w, h };
                v->dwBitRate = br; v->dwBitErrorRate = ber; v->AvgTimePerFrame = atpf;
            } else {
                VIH_rep *v = (VIH_rep *)buf;
                v->rcSource = { 0, 0, w, h }; v->rcTarget = { 0, 0, w, h };
                v->dwBitRate = br; v->dwBitErrorRate = ber; v->AvgTimePerFrame = atpf;
            }
            bih->biSize = sizeof(BITMAPINFOHEADER_);
            bih->biWidth = w; bih->biHeight = h; bih->biPlanes = 1;
            bih->biBitCount = (guid_eq(sub, MFVideoFormat_RGB32) || guid_eq(sub, MFVideoFormat_ARGB32)) ? 32 :
                              guid_eq(sub, MFVideoFormat_RGB24) ? 24 :
                              (guid_eq(sub, MF_RGB565) || guid_eq(sub, MF_RGB555)) ? 16 :
                              guid_eq(sub, MF_RGB8) ? 8 : 0;
            bih->biSizeImage = am->lSampleSize;
            am->cbFormat = cb;
            am->pbFormat = buf;
        }
        if (!tt::com_poke_ptr_ms(out, am)) {
            if (am->pbFormat) tt_CoTaskMemFree(am->pbFormat);
            tt_CoTaskMemFree(am);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP FreeRepresentation(GUID, void *rep) override
    {
        if (!rep) return S_OK;
        struct AM_MEDIA_TYPE_rep {
            GUID majortype, subtype;
            BOOL bFixedSizeSamples, bTemporalCompression;
            ULONG lSampleSize;
            GUID formattype;
            tt::IUnknown *pUnk;
            ULONG cbFormat;
            BYTE *pbFormat;
        };
        AM_MEDIA_TYPE_rep snap{};
        if (!tt_probe_peek_copy(&snap, rep, sizeof(snap))) return E_POINTER;
        if (snap.pbFormat) tt_CoTaskMemFree(snap.pbFormat);
        tt_CoTaskMemFree(rep);
        return S_OK;
    }
};

/* ================================================================== buffers and samples */

class MemoryBuffer final : public tt::Com<MemoryBuffer, IMFMediaBuffer_> {
    uint8_t *raw_, *data_;
    DWORD max_, cur_ = 0;
public:
    MemoryBuffer(uint8_t *raw, DWORD max, DWORD align)
    {
        raw_ = raw;
        data_ = (uint8_t *)(((uintptr_t)raw_ + align) & ~(uintptr_t)align);
        max_ = max;
    }
    ~MemoryBuffer() { free(raw_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaBuffer }); }
    HRESULT WINAPI TT_NOSP Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data || !tt_mem_writable(data, sizeof(*data))) return E_POINTER;
        if (max && !tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        if (cur && !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        DWORD prev_max = 0, prev_cur = 0;
        bool have_max = max && tt_probe_peek_copy(&prev_max, max, sizeof(prev_max));
        bool have_cur = cur && tt_probe_peek_copy(&prev_cur, cur, sizeof(prev_cur));
        bool wrote_max = false, wrote_cur = false;
        bool ok = true;
        if (max) { ok = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), max_); wrote_max = ok; }
        if (ok && cur) { ok = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cur), cur_); wrote_cur = ok; }
        if (ok) ok = tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), data_);
        if (!ok) {
            if (wrote_cur && have_cur) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cur), prev_cur);
            if (wrote_max && have_max) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), prev_max);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { return S_OK; }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override
    {
        return (len && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), cur_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override
    {
        return (len && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), max_)) ? S_OK : E_POINTER;
    }
};

} // namespace

namespace tt_mfplat_com {
struct IMFDesiredSample_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDesiredSampleTimeAndDuration(LONGLONG *time, LONGLONG *duration) = 0;
    virtual void WINAPI SetDesiredSampleTimeAndDuration(LONGLONG time, LONGLONG duration) = 0;
    virtual void WINAPI Clear() = 0;
};
} // namespace tt_mfplat_com

namespace {
using tt_mfplat_com::IMFDesiredSample_;
TT_GUID(IID_IMFDesiredSample_, 0x56c294d0, 0x753e, 0x4260, 0x8d, 0x61, 0xa3, 0xd8, 0x82, 0x0b, 0x1d, 0x54);

static void drain_unkbox_vec(void *p)
{
    auto *v = static_cast<std::vector<tt_mfattr::UnkBox *> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo rearm(v, drain_unkbox_vec);
    while (!v->empty()) {
        tt_mfattr::UnkBox *b = v->back();
        v->pop_back();
        if (b) b->unpin();
    }
    rearm.end();
    delete v;
}
class Sample;
/* IMFTrackedSample (MFCreateTrackedSample): a tear-off of the sample */
class TrackedIface final : public IMFTrackedSample_ {
public:
    Sample *s;
    explicit TrackedIface(Sample *o) : s(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetAllocator(IMFAsyncCallback_ *cb, tt::IUnknown *state) override;
};
/* IMFDesiredSample (MFCreateVideoSampleFromSurface): a tear-off of EVR video samples */
class DesiredIface final : public IMFDesiredSample_ {
public:
    Sample *s;
    explicit DesiredIface(Sample *o) : s(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetDesiredSampleTimeAndDuration(LONGLONG *time, LONGLONG *duration) override;
    void WINAPI SetDesiredSampleTimeAndDuration(LONGLONG time, LONGLONG duration) override;
    void WINAPI Clear() override;
};
class Sample final : public Attributes<Sample, IMFSample_> {
    DWORD flags_ = 0;
    LONGLONG time_ = 0, duration_ = 0;
    bool has_time_ = false, has_duration_ = false;
    std::vector<tt_mfattr::UnkBox *> buffers_;
    uint64_t buf_gen_ = 0;
    LONG own_refs_ = 1;
public:
    /* tracked samples: once only the async result's references are left (it holds the sample, and
     * the state when that is the sample), the allocator's callback runs with it on a work queue */
    bool tracked_ = false;
    bool desired_ = false;
    bool surface_sample_ = false;
    bool has_desired_ = false;
    LONGLONG desired_time_ = 0, desired_duration_ = 0;
    TrackedIface tracked_iface_{ this };
    DesiredIface desired_iface_{ this };
    IMFAsyncResult_ *tracked_result_ = nullptr;
    ULONG tracked_refs_ = 0;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Sample *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        while (!self->buffers_.empty()) {
            tt_mfattr::UnkBox *b = self->buffers_.back();
            self->buffers_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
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
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Sample *p) { destroy(p); }
    [[gnu::noinline, gnu::cold]] static ULONG WINAPI release_tracked_cold(Sample *self);
    ~Sample()
    {
        buffers_.clear();
        for (auto &it : items_) {
            if (it.second.vt == tt_mfattr::T_UNKNOWN) { it.second.unk_box = nullptr; it.second.vt = 0; }
        }
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tracked_ && guid_eq(g, IID_IMFTrackedSample)) { AddRef(); return tt_com_qi_publish_ref(out, &tracked_iface_, static_cast<IMFSample_ *>(this)); }
        if (desired_ && guid_eq(g, IID_IMFDesiredSample_)) { AddRef(); return tt_com_qi_publish_ref(out, &desired_iface_, static_cast<IMFSample_ *>(this)); }
        return qi(g, out, { &IID_IMFAttributes, &IID_IMFSample });
    }
    ULONG WINAPI Release() override;
    HRESULT set_allocator(IMFAsyncCallback_ *cb, tt::IUnknown *state);
    HRESULT get_desired(LONGLONG *time, LONGLONG *duration)
    {
        if (!time || !duration || !tt_mem_writable(time, sizeof(*time)) || !tt_mem_writable(duration, sizeof(*duration))) return E_POINTER;
        LONGLONG t = 0, d = 0;
        {
            tt::CallLock l(&lock_);
            if (!has_desired_) return (HRESULT)0xC00D36D6u /* MF_E_NOT_AVAILABLE */;
            t = desired_time_;
            d = desired_duration_;
        }
        LONGLONG prev_t = 0;
        bool have_prev_t = tt_probe_peek_copy(&prev_t, time, sizeof(prev_t));
        if (!tt_poke_copy(time, &t, sizeof(t))) return E_POINTER;
        if (!tt_poke_copy(duration, &d, sizeof(d))) {
            if (have_prev_t) (void)tt_poke_copy(time, &prev_t, sizeof(prev_t));
            return E_POINTER;
        }
        return S_OK;
    }
    void set_desired(LONGLONG time, LONGLONG duration)
    {
        tt::CallLock l(&lock_);
        desired_time_ = time;
        desired_duration_ = duration;
        has_desired_ = true;
    }
    void clear_desired()
    {
        DeleteAllItems();
        tt::CallLock l(&lock_);
        desired_time_ = 0;
        desired_duration_ = 0;
        has_desired_ = false;
        time_ = 0;
        duration_ = 0;
        has_time_ = false;
        has_duration_ = false;
        flags_ = 0;
    }
    HRESULT WINAPI GetSampleFlags(DWORD *flags) override
    {
        if (!flags) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), flags_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetSampleFlags(DWORD flags) override { flags_ = flags; return S_OK; }
    HRESULT WINAPI GetSampleTime(LONGLONG *t) override
    {
        if (!t) return E_INVALIDARG;
        if (!tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        if (!has_time_) return MF_E_NO_SAMPLE_TIMESTAMP;
        return tt_poke_copy(t, &time_, sizeof(time_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetSampleTime(LONGLONG t) override { time_ = t; has_time_ = true; return S_OK; }
    HRESULT WINAPI GetSampleDuration(LONGLONG *d) override
    {
        if (!d) return E_INVALIDARG;
        if (!tt_mem_writable(d, sizeof(*d))) return E_POINTER;
        if (!has_duration_) return MF_E_NO_SAMPLE_DURATION;
        return tt_poke_copy(d, &duration_, sizeof(duration_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetSampleDuration(LONGLONG d) override { duration_ = d; has_duration_ = true; return S_OK; }
    HRESULT WINAPI GetBufferCount(DWORD *n) override
    {
        if (!n) return E_INVALIDARG;
        if (!tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt;
        { tt::CallLock l(&lock_); cnt = (DWORD)buffers_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetBufferByIndex(DWORD i, IMFMediaBuffer_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke(out, (IMFMediaBuffer_ *)nullptr)) return E_POINTER;
        tt_mfattr::UnkBox *b = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= buffers_.size()) return E_INVALIDARG;
            b = buffers_[i];
            if (b) b->pin();
        }
        if (!b || !b->ptr) { if (b) b->unpin(); return E_UNEXPECTED_; }
        tt::CallRefs refs;
        refs.hold(b, tt_mfattr::unkbox_drop);
        auto *mb = static_cast<IMFMediaBuffer_ *>(b->ptr);
        if (!tt::com_addref_safe(mb)) return E_UNEXPECTED_;
        return tt::com_publish_guest_owned(out, mb);
    }
    HRESULT WINAPI ConvertToContiguousBuffer(IMFMediaBuffer_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (surface_sample_) return E_NOTIMPL;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(static_cast<IMFSample_ *>(this));
        for (;;) {
            tt::CallRefs refs;
            static constexpr size_t kSnapSbo = 4;
            tt_mfattr::UnkBox *sbo[kSnapSbo];
            size_t sbo_n = 0;
            std::vector<tt_mfattr::UnkBox *> *snap = nullptr;
            uint64_t gen = 0;
            {
                tt::CallLock l(&lock_);
                if (buffers_.empty()) return E_UNEXPECTED_;
                if (buffers_.size() <= kSnapSbo) {
                    sbo_n = buffers_.size();
                    if (sbo_n > 1) gen = buf_gen_;
                    for (size_t i = 0; i < sbo_n; i++) {
                        tt_mfattr::UnkBox *b = buffers_[i];
                        if (b) b->pin();
                        sbo[i] = b;
                    }
                }
            }
            if (sbo_n == 0) {
                snap = new (std::nothrow) std::vector<tt_mfattr::UnkBox *>();
                if (!snap) return E_OUTOFMEMORY;
                refs.hold(snap, drain_unkbox_vec);
                tt::CallLock l(&lock_);
                if (buffers_.empty()) return E_UNEXPECTED_;
                if (!tt::try_vec_grow(*snap, buffers_.size())) return E_OUTOFMEMORY;
                if (buffers_.size() == 1) {
                    tt_mfattr::UnkBox *b = buffers_[0];
                    if (b) b->pin();
                    snap->push_back(b);
                } else {
                    gen = buf_gen_;
                    for (auto *b : buffers_) { if (b) b->pin(); snap->push_back(b); }
                }
            } else {
                for (size_t i = 0; i < sbo_n; i++)
                    if (sbo[i]) refs.hold(sbo[i], tt_mfattr::unkbox_drop);
            }
            tt_mfattr::UnkBox *const *items = snap ? snap->data() : sbo;
            size_t item_n = snap ? snap->size() : sbo_n;
            if (item_n == 1) {
                if (out && items[0] && items[0]->ptr) {
                    auto *mb = static_cast<IMFMediaBuffer_ *>(items[0]->ptr);
                    if (tt::com_addref_safe(mb))
                        return tt::com_publish_guest_owned(out, mb);
                }
                return S_OK;
            }
            /* Copy outside lock_ so guest IMFMediaBuffer::GetCurrentLength/Lock/Unlock never run under lock_. */
            uint64_t total64 = 0;
            for (size_t idx = 0; idx < item_n; idx++) {
                tt_mfattr::UnkBox *b = items[idx];
                DWORD n = 0;
                if (b && b->ptr && tt_probe_com_iface(b->ptr, 6, true)) {
                    tt::AppCall app;
                    static_cast<IMFMediaBuffer_ *>(b->ptr)->GetCurrentLength(&n);
                }
                total64 += n;
                if (total64 > UINT32_MAX) return E_OUTOFMEMORY;
            }
            DWORD total = (DWORD)total64;
            uint64_t need = total64 + 16;
            if (need > SIZE_MAX) return E_OUTOFMEMORY;
            uint8_t *raw = (uint8_t *)calloc(1, (size_t)need);
            if (!raw) return E_OUTOFMEMORY;
            IMFMediaBuffer_ *nb = new (std::nothrow) MemoryBuffer(raw, total, 15);
            if (!nb) { free(raw); return E_OUTOFMEMORY; }
            refs.hold(nb);
            BYTE *dst_p = nullptr; DWORD dst_max = 0;
            HRESULT hr = nb->Lock(&dst_p, &dst_max, nullptr);
            if (hr >= 0) {
                refs.locked(nb);
                DWORD off = 0;
                for (size_t idx = 0; idx < item_n; idx++) {
                    tt_mfattr::UnkBox *b = items[idx];
                    if (!b || !b->ptr) continue;
                    auto *sb = static_cast<IMFMediaBuffer_ *>(b->ptr);
                    if (!tt_probe_com_iface(sb, 6, true)) { hr = E_INVALIDARG; break; }
                    BYTE *p = nullptr; DWORD n = 0;
                    { tt::AppCall app; hr = sb->Lock(&p, nullptr, &n); }
                    if (hr < 0) break;
                    refs.hold(sb, [](void *x) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(x)->Unlock(); });
                    if (n > dst_max - off) { refs.undo(sb); hr = MF_E_BUFFERTOOSMALL; break; }
                    if (n && (!p || !dst_p)) { refs.undo(sb); hr = E_UNEXPECTED_; break; }
                    if (n && !tt_peek_copy(dst_p + off, p, n)) { refs.undo(sb); hr = E_INVALIDARG; break; }
                    refs.undo(sb);
                    off += n;
                }
                refs.undo(nb);
                if (hr >= 0) hr = nb->SetCurrentLength(off);
            }
            if (hr < 0) return hr;
            refs.give(nb);
            tt_mfattr::UnkBox *nbox = tt_mfattr::UnkBox::adopt(nb);
            if (!nbox) return E_OUTOFMEMORY;
            auto *drop = new (std::nothrow) std::vector<tt_mfattr::UnkBox *>();
            if (!drop || !tt::try_vec_grow(*drop, 1)) { delete drop; nbox->unpin(); return E_OUTOFMEMORY; }
            refs.hold(drop, drain_unkbox_vec);
            tt_mfattr::UnkBox *ret_box = nullptr;
            bool retry = false;
            {
                tt::CallLock l(&lock_);
                if (buf_gen_ == gen) {
                    drop->swap(buffers_);
                    buffers_.push_back(nbox);
                    buf_gen_++;
                    ret_box = nbox;
                    if (out) ret_box->pin();
                } else {
                    drop->push_back(nbox);
                    if (buffers_.size() == 1) {
                        ret_box = buffers_[0];
                        if (out && ret_box) ret_box->pin();
                    } else if (buffers_.empty()) {
                        hr = E_UNEXPECTED_;
                    } else {
                        retry = true;
                    }
                }
            }
            if (out && ret_box) refs.hold(ret_box, tt_mfattr::unkbox_drop);
            while (!drop->empty()) {
                tt_mfattr::UnkBox *x = drop->back();
                drop->pop_back();
                if (x) x->unpin();
            }
            refs.undo(drop);
            if (retry) continue;
            if (hr >= 0 && out && ret_box && ret_box->ptr) {
                auto *mb = static_cast<IMFMediaBuffer_ *>(ret_box->ptr);
                if (tt::com_addref_safe(mb))
                    return tt::com_publish_guest_owned(out, mb);
            }
            return hr;
        }
    }
    HRESULT WINAPI AddBuffer(IMFMediaBuffer_ *b) override
    {
        if (!b || !tt_probe_com_iface(b, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFSample_ *>(this));
        { tt::AppCall app; b->AddRef(); }
        refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
        tt_mfattr::UnkBox *box = tt_mfattr::UnkBox::adopt(b);
        if (!box) return E_OUTOFMEMORY;
        refs.give(b);
        bool ok = false;
        {
            tt::CallLock l(&lock_);
            size_t need = 0;
            if (tt::checked_add(buffers_.size(), (size_t)1, &need) && tt::try_vec_grow(buffers_, need)) {
                buffers_.push_back(box);
                buf_gen_++;
                ok = true;
            }
        }
        if (!ok) {
            box->unpin();
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveBufferByIndex(DWORD i) override
    {
        tt_mfattr::UnkBox *drop = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= buffers_.size()) return E_INVALIDARG;
            drop = buffers_[i];
            buffers_.erase(buffers_.begin() + i);
            buf_gen_++;
        }
        if (drop) drop->unpin();
        return S_OK;
    }
    HRESULT WINAPI RemoveAllBuffers() override
    {
        tt::SelfPin<Sample> self(this);
        static constexpr size_t kDropSbo = 4;
        tt_mfattr::UnkBox *sbo[kDropSbo] = {};
        size_t sbo_n = 0;
        bool need_heap = false;
        {
            tt::CallLock l(&lock_);
            if (buffers_.empty()) { buf_gen_++; return S_OK; }
            if (buffers_.size() <= kDropSbo) {
                sbo_n = buffers_.size();
                for (size_t i = 0; i < sbo_n; i++) sbo[i] = buffers_[i];
                buffers_.clear();
                buf_gen_++;
            } else {
                need_heap = true;
            }
        }
        if (!need_heap) {
            if (sbo_n == 1) {
                if (sbo[0]) sbo[0]->unpin();
                return S_OK;
            }
            tt::UnwindUndo u0(sbo[0], tt_mfattr::unkbox_drop);
            tt::UnwindUndo u1(sbo[1], tt_mfattr::unkbox_drop);
            tt::UnwindUndo u2(sbo_n > 2 ? sbo[2] : nullptr, tt_mfattr::unkbox_drop);
            tt::UnwindUndo u3(sbo_n > 3 ? sbo[3] : nullptr, tt_mfattr::unkbox_drop);
            if (sbo_n > 3) { u3.end(); if (sbo[3]) sbo[3]->unpin(); }
            if (sbo_n > 2) { u2.end(); if (sbo[2]) sbo[2]->unpin(); }
            u1.end(); if (sbo[1]) sbo[1]->unpin();
            u0.end(); if (sbo[0]) sbo[0]->unpin();
            return S_OK;
        }
        auto *drop = new (std::nothrow) std::vector<tt_mfattr::UnkBox *>();
        if (drop) {
            tt::UnwindUndo u(drop, drain_unkbox_vec);
            {
                tt::CallLock l(&lock_);
                drop->swap(buffers_);
                buf_gen_++;
            }
            while (!drop->empty()) {
                tt_mfattr::UnkBox *b = drop->back();
                drop->pop_back();
                if (b) b->unpin();
            }
            u.end();
            delete drop;
            return S_OK;
        }
        for (;;) {
            tt_mfattr::UnkBox *b = nullptr;
            {
                tt::CallLock l(&lock_);
                if (buffers_.empty()) { buf_gen_++; break; }
                b = buffers_.back();
                buffers_.pop_back();
                buf_gen_++;
            }
            if (b) b->unpin();
        }
        return S_OK;
    }
    HRESULT WINAPI GetTotalLength(DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        static constexpr size_t kSnapSbo = 4;
        tt_mfattr::UnkBox *sbo[kSnapSbo];
        size_t sbo_n = 0;
        bool need_heap = false;
        bool is_empty = false;
        {
            tt::CallLock l(&lock_);
            if (buffers_.empty()) {
                is_empty = true;
            } else if (buffers_.size() <= kSnapSbo) {
                sbo_n = buffers_.size();
                for (size_t i = 0; i < sbo_n; i++) {
                    tt_mfattr::UnkBox *b = buffers_[i];
                    if (b) b->pin();
                    sbo[i] = b;
                }
            } else {
                need_heap = true;
            }
        }
        if (is_empty) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), 0) ? S_OK : E_POINTER;
        tt::CallRefs refs;
        std::vector<tt_mfattr::UnkBox *> *snap = nullptr;
        if (need_heap) {
            snap = new (std::nothrow) std::vector<tt_mfattr::UnkBox *>();
            if (!snap) return E_OUTOFMEMORY;
            refs.hold(snap, drain_unkbox_vec);
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(*snap, buffers_.size())) return E_OUTOFMEMORY;
            for (auto *b : buffers_) { if (b) b->pin(); snap->push_back(b); }
        } else {
            for (size_t i = 0; i < sbo_n; i++)
                if (sbo[i]) refs.hold(sbo[i], tt_mfattr::unkbox_drop);
        }
        tt_mfattr::UnkBox *const *items = snap ? snap->data() : sbo;
        size_t item_n = snap ? snap->size() : sbo_n;
        uint64_t t = 0;
        for (size_t idx = 0; idx < item_n; idx++) {
            tt_mfattr::UnkBox *b = items[idx];
            DWORD n = 0;
            if (b && b->ptr && tt_probe_com_iface(b->ptr, 6, true)) {
                tt::AppCall app;
                static_cast<IMFMediaBuffer_ *>(b->ptr)->GetCurrentLength(&n);
            }
            t += n;
            if (t > UINT32_MAX) return (HRESULT)0x80070216;   /* HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) */
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), (DWORD)t) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CopyToBuffer(IMFMediaBuffer_ *dst) override
    {
        if (surface_sample_) return E_NOTIMPL;
        if (!dst || !tt_probe_com_iface(dst, 7, true)) return E_INVALIDARG;
        static constexpr size_t kSnapSbo = 4;
        tt_mfattr::UnkBox *sbo[kSnapSbo];
        size_t sbo_n = 0;
        bool need_heap = false;
        {
            tt::CallLock l(&lock_);
            if (buffers_.size() <= kSnapSbo) {
                sbo_n = buffers_.size();
                for (size_t i = 0; i < sbo_n; i++) {
                    tt_mfattr::UnkBox *b = buffers_[i];
                    if (b) b->pin();
                    sbo[i] = b;
                }
            } else {
                need_heap = true;
            }
        }
        tt::CallRefs refs;
        std::vector<tt_mfattr::UnkBox *> *snap = nullptr;
        if (need_heap) {
            snap = new (std::nothrow) std::vector<tt_mfattr::UnkBox *>();
            if (!snap) return E_OUTOFMEMORY;
            refs.hold(snap, drain_unkbox_vec);
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(*snap, buffers_.size())) return E_OUTOFMEMORY;
            for (auto *b : buffers_) { if (b) b->pin(); snap->push_back(b); }
        } else {
            for (size_t i = 0; i < sbo_n; i++)
                if (sbo[i]) refs.hold(sbo[i], tt_mfattr::unkbox_drop);
        }
        tt_mfattr::UnkBox *const *items = snap ? snap->data() : sbo;
        size_t item_n = snap ? snap->size() : sbo_n;
        uint64_t total64 = 0;
        DWORD max = 0;
        for (size_t idx = 0; idx < item_n; idx++) {
            tt_mfattr::UnkBox *b = items[idx];
            DWORD n = 0;
            if (b && b->ptr && tt_probe_com_iface(b->ptr, 6, true)) {
                tt::AppCall app;
                static_cast<IMFMediaBuffer_ *>(b->ptr)->GetCurrentLength(&n);
            }
            total64 += n;
            if (total64 > UINT32_MAX) return MF_E_BUFFERTOOSMALL;
        }
        BYTE *out = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = dst->Lock(&out, &max, nullptr); }
        if (hr < 0) return hr;
        refs.hold(dst, [](void *x) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(x)->Unlock(); });
        if (total64 > (uint64_t)max) return MF_E_BUFFERTOOSMALL;
        DWORD off = 0;
        for (size_t idx = 0; idx < item_n; idx++) {
            tt_mfattr::UnkBox *b = items[idx];
            if (!b || !b->ptr) continue;
            auto *sb = static_cast<IMFMediaBuffer_ *>(b->ptr);
            if (!tt_probe_com_iface(sb, 6, true)) return E_INVALIDARG;
            BYTE *p = nullptr; DWORD n = 0;
            { tt::AppCall app; hr = sb->Lock(&p, nullptr, &n); }
            if (hr < 0) return hr;
            refs.hold(sb, [](void *x) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(x)->Unlock(); });
            if (n > max - off) return MF_E_BUFFERTOOSMALL;
            if (n && (!p || !out)) return E_UNEXPECTED_;
            if (n && !tt_copy_guest(out + off, p, n)) return E_INVALIDARG;
            refs.undo(sb);
            off += n;
        }
        refs.undo(dst);
        { tt::AppCall app; return dst->SetCurrentLength(off); }
    }
};

/* ================================================================== async results and work queues
 * Work-queue, async-result, timer, wait, periodic-callback and MMCSS implementations live in
 * src/rtworkq.cpp (Windows 8+ delegates mfplat to rtworkq). */

ULONG WINAPI __attribute__((noinline, cold)) Sample::release_tracked_cold(Sample *self)
{
    IMFAsyncResult_ *r = nullptr;
    ULONG n;
    {
        tt::CallLock l(&self->lock_);
        if (self->tracked_result_) {
            n = (ULONG)__atomic_sub_fetch(&self->own_refs_, 1, __ATOMIC_ACQ_REL);   /* the result still holds a reference: the sample outlives this */
            if (n == self->tracked_refs_) { r = self->tracked_result_; self->tracked_result_ = nullptr; self->tracked_refs_ = 0; }
        } else if (__atomic_load_n(&self->own_refs_, __ATOMIC_ACQUIRE) == 1) {
            /* Sole remaining reference: decrement and destroy off-lock */
            n = 0;
        } else {
            /* own_refs_ >= 2 and every Release on a tracked sample takes lock_, so dropping
             * this ref cannot reach 0 while lock_ is held. */
            n = (ULONG)__atomic_sub_fetch(&self->own_refs_, 1, __ATOMIC_ACQ_REL);
        }
    }
    if (!n && !r) {
        LONG rem = __atomic_sub_fetch(&self->own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!rem, 0)) { destroy_cold(self); return 0; }
        return (ULONG)rem;
    }
    if (r) tt_rtwq_invoke_callback_take(r);   /* the work item owns the result (and so the sample) */
    return n;
}
ULONG WINAPI __attribute__((no_stack_protector)) Sample::Release()
{
    if (__builtin_expect(tracked_, 0)) return release_tracked_cold(this);
    LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
    return (ULONG)r;
}
HRESULT Sample::set_allocator(IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    {
        tt::CallLock l(&lock_);
        if (tracked_result_) return MF_E_NOTACCEPTING;
    }
    if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
    if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
    IMFAsyncResult_ *ar = nullptr;
    HRESULT hr;
    {
        tt::AppCall app;
        hr = tt_rtwq_create_async_result(static_cast<IMFSample_ *>(this), cb, state, &ar);
    }
    if (hr < 0 || !ar) return hr < 0 ? hr : E_OUTOFMEMORY;
    bool installed = false;
    {
        tt::CallLock l(&lock_);
        if (!tracked_result_) {
            tracked_result_ = ar;
            tracked_refs_ = 1 + (state == static_cast<tt::IUnknown *>(&tracked_iface_) ||
                                 state == static_cast<tt::IUnknown *>(&desired_iface_) ||
                                 state == static_cast<tt::IUnknown *>(static_cast<IMFSample_ *>(this)));
            installed = true;
        }
    }
    if (!installed) {
        { tt::AppCall app; ar->Release(); }
        return MF_E_NOTACCEPTING;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP TrackedIface::QueryInterface(const GUID &iid, void **out) { return s->QueryInterface(iid, out); }
ULONG WINAPI TrackedIface::AddRef() { return s->AddRef(); }
ULONG WINAPI TrackedIface::Release() { return s->Release(); }
HRESULT WINAPI TrackedIface::SetAllocator(IMFAsyncCallback_ *cb, tt::IUnknown *state) { return s->set_allocator(cb, state); }

HRESULT WINAPI TT_NOSP DesiredIface::QueryInterface(const GUID &iid, void **out) { return s->QueryInterface(iid, out); }
ULONG WINAPI DesiredIface::AddRef() { return s->AddRef(); }
ULONG WINAPI DesiredIface::Release() { return s->Release(); }
HRESULT WINAPI DesiredIface::GetDesiredSampleTimeAndDuration(LONGLONG *time, LONGLONG *duration) { return s->get_desired(time, duration); }
void WINAPI DesiredIface::SetDesiredSampleTimeAndDuration(LONGLONG time, LONGLONG duration) { s->set_desired(time, duration); }
void WINAPI DesiredIface::Clear() { s->clear_desired(); }

}   /* namespace */

static HRESULT create_memory_buffer(DWORD max, DWORD align, IMFMediaBuffer_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    uint64_t need = (uint64_t)max + (uint64_t)align + 1;
    if (need > SIZE_MAX) return E_OUTOFMEMORY;
    uint8_t *raw = (uint8_t *)calloc(1, (size_t)need);
    if (!raw) return E_OUTOFMEMORY;
    MemoryBuffer *mb = new (std::nothrow) MemoryBuffer(raw, max, align);
    if (!mb) { free(raw); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(mb), mb);
}
HRESULT tt_mf_create_media_type(IMFMediaType_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    MediaType *mt = new (std::nothrow) MediaType;
    return tt::com_publish_owned(out, static_cast<IMFMediaType_ *>(mt), mt);
}
HRESULT tt_mf_create_sample(IMFSample_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Sample *s = new (std::nothrow) Sample;
    return tt::com_publish_owned(out, static_cast<IMFSample_ *>(s), s);
}
HRESULT tt_mf_create_memory_buffer(DWORD max, IMFMediaBuffer_ **out) { return create_memory_buffer(max, 15, out); }

static WINAPI HRESULT tt_MFCreateAttributes(IMFAttributes_ **out, UINT size)
{
    (void)size;
    if (!out || !tt::com_clear(out)) return E_POINTER;
    AttributeStore *a = new (std::nothrow) AttributeStore;
    return tt::com_publish_owned(out, static_cast<IMFAttributes_ *>(a), a);
}
static WINAPI HRESULT tt_MFCreateMediaType(IMFMediaType_ **out) { return tt_mf_create_media_type(out); }
static WINAPI HRESULT tt_MFCreateSample(IMFSample_ **out) { return tt_mf_create_sample(out); }
static WINAPI HRESULT tt_MFCreateMemoryBuffer(DWORD max, IMFMediaBuffer_ **out) { return tt_mf_create_memory_buffer(max, out); }
static WINAPI HRESULT tt_MFCreateTrackedSample(IMFTrackedSample_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Sample *s = new (std::nothrow) Sample;
    if (!s) return E_OUTOFMEMORY;
    s->tracked_ = true;
    return tt::com_publish_owned(out, static_cast<IMFTrackedSample_ *>(&s->tracked_iface_), s);
}
HRESULT tt_mf_create_tracked_sample(IMFSample_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Sample *s = new (std::nothrow) Sample;
    if (!s) return E_OUTOFMEMORY;
    s->tracked_ = true;
    return tt::com_publish_owned(out, static_cast<IMFSample_ *>(s), s);
}
HRESULT tt_mf_create_video_sample(IMFSample_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Sample *s = new (std::nothrow) Sample;
    if (!s) return E_OUTOFMEMORY;
    s->tracked_ = true; s->desired_ = true;
    return tt::com_publish_owned(out, static_cast<IMFSample_ *>(s), s);
}
HRESULT tt_mf_create_surface_video_sample(IMFSample_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Sample *s = new (std::nothrow) Sample;
    if (!s) return E_OUTOFMEMORY;
    s->tracked_ = true; s->desired_ = true; s->surface_sample_ = true;
    return tt::com_publish_owned(out, static_cast<IMFSample_ *>(s), s);
}
static WINAPI HRESULT tt_MFCreateAlignedMemoryBuffer(DWORD max, DWORD align, IMFMediaBuffer_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (align > 0x100000u || (align & (align + 1))) return E_INVALIDARG;   /* MF_xBYTE_ALIGNMENT: 2^n - 1, capped at 1 MiB */
    return create_memory_buffer(max, align < 15 ? 15 : align, out);
}
static WINAPI TT_NOSP HRESULT tt_MFCreateAsyncResult(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out)
{
    return tt_rtwq_create_async_result(obj, cb, state, out);
}
static WINAPI TT_NOSP HRESULT tt_MFInvokeCallback(IMFAsyncResult_ *result) { return tt_rtwq_invoke_callback(result); }
static WINAPI TT_NOSP HRESULT tt_MFPutWorkItemEx(DWORD queue, IMFAsyncResult_ *result) { return tt_rtwq_put_work_item(queue, 0, result); }
static WINAPI TT_NOSP HRESULT tt_MFPutWorkItemEx2(DWORD queue, LONG priority, IMFAsyncResult_ *result) { return tt_rtwq_put_work_item(queue, priority, result); }
static WINAPI TT_NOSP HRESULT tt_MFPutWorkItem(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_put_work_item_cb(queue, 0, cb, state); }
static WINAPI TT_NOSP HRESULT tt_MFPutWorkItem2(DWORD queue, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_put_work_item_cb(queue, priority, cb, state); }
static WINAPI TT_NOSP HRESULT tt_MFAllocateWorkQueueEx(int type, DWORD *queue) { return tt_rtwq_allocate_work_queue(type, queue); }
static WINAPI TT_NOSP HRESULT tt_MFAllocateWorkQueue(DWORD *queue) { return tt_rtwq_allocate_work_queue(0, queue); }
static WINAPI TT_NOSP HRESULT tt_MFAllocateSerialWorkQueue(DWORD target_queue, DWORD *queue) { return tt_rtwq_allocate_serial_work_queue(target_queue, queue); }
static WINAPI TT_NOSP HRESULT tt_MFLockWorkQueue(DWORD queue) { return tt_rtwq_lock_work_queue(queue); }
static WINAPI TT_NOSP HRESULT tt_MFUnlockWorkQueue(DWORD queue) { return tt_rtwq_unlock_work_queue(queue); }
static WINAPI TT_NOSP HRESULT tt_MFLockSharedWorkQueue(const WCHAR *usageclass, LONG priority, DWORD *taskid, DWORD *queue) { return tt_rtwq_lock_shared_work_queue(usageclass, priority, taskid, queue); }
static WINAPI TT_NOSP HRESULT tt_MFJoinWorkQueue(DWORD queue, HANDLE hFile, HANDLE *cookie) { return tt_rtwq_join_work_queue(queue, hFile, cookie); }
static WINAPI TT_NOSP HRESULT tt_MFUnjoinWorkQueue(DWORD queue, HANDLE cookie) { return tt_rtwq_unjoin_work_queue(queue, cookie); }
static WINAPI TT_NOSP HRESULT tt_MFBeginRegisterWorkQueueWithMMCSS(DWORD queue, const WCHAR *usage_class, DWORD taskid, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_begin_register_work_queue_with_mmcss(queue, usage_class, taskid, 0, cb, state); }
static WINAPI TT_NOSP HRESULT tt_MFBeginRegisterWorkQueueWithMMCSSEx(DWORD queue, const WCHAR *usage_class, DWORD taskid, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_begin_register_work_queue_with_mmcss(queue, usage_class, taskid, priority, cb, state); }
static WINAPI TT_NOSP HRESULT tt_MFEndRegisterWorkQueueWithMMCSS(IMFAsyncResult_ *result, DWORD *taskid) { return tt_rtwq_end_register_work_queue_with_mmcss(result, taskid); }
static WINAPI TT_NOSP HRESULT tt_MFBeginUnregisterWorkQueueWithMMCSS(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_begin_unregister_work_queue_with_mmcss(queue, cb, state); }
static WINAPI TT_NOSP HRESULT tt_MFEndUnregisterWorkQueueWithMMCSS(IMFAsyncResult_ *result) { return tt_rtwq_end_unregister_work_queue_with_mmcss(result); }
static WINAPI TT_NOSP HRESULT tt_MFGetWorkQueueMMCSSClass(DWORD queue, WCHAR *mmcss_class, DWORD *length) { return tt_rtwq_get_work_queue_mmcss_class(queue, mmcss_class, length); }
static WINAPI TT_NOSP HRESULT tt_MFGetWorkQueueMMCSSPriority(DWORD queue, LONG *priority) { return tt_rtwq_get_work_queue_mmcss_priority(queue, priority); }
static WINAPI TT_NOSP HRESULT tt_MFGetWorkQueueMMCSSTaskId(DWORD queue, DWORD *taskid) { return tt_rtwq_get_work_queue_mmcss_task_id(queue, taskid); }
static WINAPI TT_NOSP HRESULT tt_MFRegisterPlatformWithMMCSS(const WCHAR *usage_class, DWORD *taskid, LONG priority) { return tt_rtwq_register_platform_with_mmcss(usage_class, taskid, priority); }
static WINAPI TT_NOSP HRESULT tt_MFUnregisterPlatformFromMMCSS(void) { return tt_rtwq_unregister_platform_from_mmcss(); }
static WINAPI TT_NOSP HRESULT tt_MFScheduleWorkItemEx(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key) { return tt_rtwq_schedule_work_item(result, timeout, key); }
static WINAPI TT_NOSP HRESULT tt_MFScheduleWorkItem(IMFAsyncCallback_ *cb, tt::IUnknown *state, LONGLONG timeout, ULONGLONG *key) { return tt_rtwq_schedule_work_item_cb(cb, state, timeout, key); }
static WINAPI TT_NOSP HRESULT tt_MFPutWaitingWorkItem(HANDLE event, LONG priority, IMFAsyncResult_ *result, ULONGLONG *key) { return tt_rtwq_put_waiting_work_item(event, priority, result, key); }
static WINAPI TT_NOSP HRESULT tt_MFCancelWorkItem(ULONGLONG key) { return tt_rtwq_cancel_work_item(key); }
static WINAPI TT_NOSP HRESULT tt_MFAddPeriodicCallback(RTWQPERIODICCALLBACK_ cb, tt::IUnknown *ctx, DWORD *key) { return tt_rtwq_add_periodic_callback(cb, ctx, key); }
static WINAPI TT_NOSP HRESULT tt_MFRemovePeriodicCallback(DWORD key) { return tt_rtwq_remove_periodic_callback(key); }
static WINAPI HRESULT tt_MFGetTimerPeriodicity(DWORD *period) { if (!tt_mf_started()) return MF_E_SHUTDOWN; if (!period || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(period), 10)) return E_POINTER; return S_OK; }

[[gnu::noinline, gnu::cold]] static WINAPI TT_NOSP HRESULT mf_path_from_url_long(const WCHAR *url, size_t ulen, WCHAR **ret_path)
{
    if (ulen >= (size_t)0x7FFFFFFEu / sizeof(WCHAR)) return E_OUTOFMEMORY;
    WCHAR *url_buf = (WCHAR *)tt_CoTaskMemAlloc((ulen + 1) * sizeof(WCHAR));
    if (!url_buf) return E_OUTOFMEMORY;
    if (ulen && !tt_probe_peek_copy(url_buf, url, ulen * sizeof(WCHAR))) {
        tt_CoTaskMemFree(url_buf);
        return E_POINTER;
    }
    url_buf[ulen] = 0;
    typedef HRESULT (WINAPI *pcfu_t)(const WCHAR *, WCHAR *, DWORD *, DWORD);
    static void *pcfu_slot;
    auto pcfu = (pcfu_t)tt_cached_builtin(&pcfu_slot, "shlwapi", "PathCreateFromUrlW");
    if (!pcfu) { tt_CoTaskMemFree(url_buf); return E_FAIL; }
    WCHAR probe[1];
    DWORD len = 1;
    HRESULT hr = pcfu(url_buf, probe, &len, 0);
    if (hr == S_OK && len == 0) {
        tt_CoTaskMemFree(url_buf);
        WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(sizeof(WCHAR));
        if (!out) return E_OUTOFMEMORY;
        out[0] = 0;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ret_path), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
        return S_OK;
    }
    if (hr != E_POINTER || len == 0) { tt_CoTaskMemFree(url_buf); return hr < 0 ? hr : E_FAIL; }
    if (len > 0x7FFFFFFEu / sizeof(WCHAR)) { tt_CoTaskMemFree(url_buf); return E_OUTOFMEMORY; }
    WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(((size_t)len + 1) * sizeof(WCHAR));
    if (!out) { tt_CoTaskMemFree(url_buf); return E_OUTOFMEMORY; }
    DWORD cap = len;
    hr = pcfu(url_buf, out, &cap, 0);
    tt_CoTaskMemFree(url_buf);
    if (hr < 0) { tt_CoTaskMemFree(out); return hr; }
    if (cap >= len) { tt_CoTaskMemFree(out); return E_FAIL; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ret_path), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_MFCreatePathFromURL(const WCHAR *url, WCHAR **ret_path)
{
    if (!ret_path || !tt::com_clear(ret_path)) return E_POINTER;
    size_t ulen = 0;
    if (!url || !tt_peek_len(url, &ulen)) return E_POINTER;
    if (__builtin_expect(ulen >= 512, 0)) return mf_path_from_url_long(url, ulen, ret_path);
    WCHAR url_buf[512];
    if (ulen && !tt_probe_peek_copy(url_buf, url, ulen * sizeof(WCHAR))) return E_POINTER;
    url_buf[ulen] = 0;
    typedef HRESULT (WINAPI *pcfu_t)(const WCHAR *, WCHAR *, DWORD *, DWORD);
    static void *pcfu_slot;
    auto pcfu = (pcfu_t)tt_cached_builtin(&pcfu_slot, "shlwapi", "PathCreateFromUrlW");
    if (!pcfu) return E_FAIL;
    WCHAR stack_buf[512];
    DWORD len = (DWORD)(sizeof stack_buf / sizeof stack_buf[0]);
    HRESULT hr = pcfu(url_buf, stack_buf, &len, 0);
    if (__builtin_expect(hr == E_POINTER && len > 0, 0)) return mf_path_from_url_long(url, ulen, ret_path);
    if (hr < 0) return hr;
    if (len >= sizeof stack_buf / sizeof stack_buf[0]) return E_FAIL;
    WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(((size_t)len + 1) * sizeof(WCHAR));
    if (!out) return E_OUTOFMEMORY;
    tt_block_move(out, stack_buf, ((size_t)len + 1) * sizeof(WCHAR));
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ret_path), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
    return S_OK;
}

/* ================================================================== events */

namespace {
static void drain_event_vec(void *p)
{
    auto *v = static_cast<std::vector<IMFMediaEvent_ *> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo rearm(v, drain_event_vec);
    while (!v->empty()) {
        IMFMediaEvent_ *e = v->back();
        v->pop_back();
        tt::com_release_safe(e);
    }
    rearm.end();
    delete v;
}
class MediaEvent final : public Attributes<MediaEvent, IMFMediaEvent_> {
    LONG own_refs_ = 1;
public:
    MediaEventType type; GUID ext; HRESULT status;
    PROPVARIANT value = {};   /* any variant type (VT_I8 start positions, VT_R4 rates, VT_UNKNOWN objects...) */
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MediaEvent *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        if (self->value.vt != VT_EMPTY) {
            PROPVARIANT pv = self->value;
            memset(&self->value, 0, sizeof(self->value));
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            prop_clear(&pv);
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
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(MediaEvent *p) { destroy(p); }
    ~MediaEvent()
    {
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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFMediaEvent }); }
    HRESULT WINAPI GetType(MediaEventType *t) override { return (t && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), (uint32_t)type)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetExtendedType(GUID *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; return tt_poke_copy(e, &ext, sizeof(ext)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetStatus(HRESULT *s) override { return (s && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), (uint32_t)status)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetValue(PROPVARIANT *v) override { if (!v) return E_POINTER; return prop_copy(v, &value); }
};

class EventQueue final : public tt::Com<EventQueue, IMFMediaEventQueue_> {
    static constexpr HRESULT MF_S_MULTIPLE_BEGIN_ = (HRESULT)0x000D36D8;
    static constexpr HRESULT MF_E_MULTIPLE_SUBSCRIBERS_ = (HRESULT)0xC00D36DA;
    pthread_mutex_t m_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c_ = PTHREAD_COND_INITIALIZER;
    std::deque<IMFMediaEvent_ *> events_;
    std::vector<std::pair<IMFAsyncResult_ *, IMFMediaEvent_ *>> completed_;
    IMFAsyncResult_ *waiting_ = nullptr;   /* a BeginGetEvent that has no event yet */
    IMFAsyncCallback_ *waiting_cb_ = nullptr;
    tt::IUnknown *waiting_state_ = nullptr;
    IMFAsyncResult_ *in_flight_ = nullptr; /* dispatched to RTWQ, awaiting EndGetEvent */
    IMFAsyncCallback_ *in_flight_cb_ = nullptr;
    tt::IUnknown *in_flight_state_ = nullptr;
    bool shutdown_ = false;
    /* hand the first event to the pending BeginGetEvent (lock held); returns the result to invoke */
    IMFAsyncResult_ *complete_locked(IMFMediaEvent_ **overflow_drop = nullptr)
    {
        if (!waiting_ || events_.empty()) return nullptr;
        IMFAsyncResult_ *r = waiting_;
        in_flight_ = r;
        in_flight_cb_ = waiting_cb_;
        in_flight_state_ = waiting_state_;
        waiting_ = nullptr;
        waiting_cb_ = nullptr;
        waiting_state_ = nullptr;
        IMFMediaEvent_ *ev = events_.front();
        events_.pop_front();
        for (auto &entry : completed_) {
            if (entry.first == r) {
                if (overflow_drop) *overflow_drop = entry.second;
                entry.second = ev;
                return r;
            }
        }
        completed_.push_back({ r, ev });   /* keep result->GetObject() == E_POINTER as on Windows */
        return r;
    }
public:
    LONG eq_refs_ = 1;
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<EventQueue *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            while (!self->events_.empty()) {
                IMFMediaEvent_ *e = self->events_.back();
                self->events_.pop_back();
                tt::com_release_safe(e);
            }
            while (!self->completed_.empty()) {
                IMFMediaEvent_ *e = self->completed_.back().second;
                self->completed_.pop_back();
                tt::com_release_safe(e);
            }
            if (auto *x = self->waiting_) { self->waiting_ = nullptr; tt::com_release_safe(x); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(EventQueue *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&eq_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&eq_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~EventQueue()
    {
        pthread_cond_destroy(&c_);
        pthread_mutex_destroy(&m_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaEventQueue }); }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override
    {
        if (!tt::com_clear(ev)) return E_POINTER;
        IMFMediaEvent_ *res = nullptr;
        {
            tt::SysvScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (waiting_ || in_flight_) return MF_E_MULTIPLE_SUBSCRIBERS_;
            while (events_.empty()) {
                if (flags & 1 /* MF_EVENT_FLAG_NO_WAIT */) return MF_E_NO_EVENTS_AVAILABLE;
                if (tt_process_only_exiter()) return MF_E_SHUTDOWN;
                tt_cond_wait_look(&c_, &m_);
                if (shutdown_) return MF_E_SHUTDOWN;
            }
            res = events_.front();
            events_.pop_front();
        }
        return tt::com_publish_guest_owned(ev, res);
    }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (waiting_ || in_flight_) {
                IMFAsyncCallback_ *cur_cb = waiting_ ? waiting_cb_ : in_flight_cb_;
                tt::IUnknown *cur_st = waiting_ ? waiting_state_ : in_flight_state_;
                if (cur_cb == cb) return cur_st == state ? MF_S_MULTIPLE_BEGIN_ : MF_E_MULTIPLE_BEGIN;
                return MF_E_MULTIPLE_SUBSCRIBERS_;
            }
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaEventQueue_ *>(this));
        IMFAsyncResult_ *ar = nullptr;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = tt_rtwq_create_async_result(nullptr, cb, state, &ar);
        }
        if (hr < 0 || !ar) return hr < 0 ? hr : E_OUTOFMEMORY;
        refs.hold(ar, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
        IMFAsyncResult_ *r = nullptr;
        IMFMediaEvent_ *ov = nullptr;
        HRESULT ret = S_OK;
        {
            tt::SysvScopedLock l(m_);
            if (shutdown_) {
                ret = MF_E_SHUTDOWN;
            } else if (waiting_ || in_flight_) {
                IMFAsyncCallback_ *cur_cb = waiting_ ? waiting_cb_ : in_flight_cb_;
                tt::IUnknown *cur_st = waiting_ ? waiting_state_ : in_flight_state_;
                if (cur_cb == cb) ret = cur_st == state ? MF_S_MULTIPLE_BEGIN_ : MF_E_MULTIPLE_BEGIN;
                else ret = MF_E_MULTIPLE_SUBSCRIBERS_;
            } else {
                size_t cneed = 0;
                if (!events_.empty() && (!tt::checked_add(completed_.size(), (size_t)1, &cneed) || !tt::try_vec_grow(completed_, cneed))) {
                    ret = E_OUTOFMEMORY;
                } else {
                    waiting_ = ar;
                    refs.give(ar);
                    ar = nullptr;
                    waiting_cb_ = cb;
                    waiting_state_ = state;
                    r = complete_locked(&ov);
                }
            }
        }
        if (ov) refs.hold(ov, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        if (r) refs.hold(r, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
        if (ar) refs.undo(ar);
        if (ov) refs.undo(ov);
        if (r) {
            refs.give(r);
            tt_rtwq_invoke_callback_take(r);
        }
        return ret;
    }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override
    {
        if (!result || !tt::com_clear(ev)) return E_POINTER;
        IMFMediaEvent_ *res = nullptr;
        bool found = false;
        {
            tt::SysvScopedLock l(m_);
            for (auto it = completed_.begin(); it != completed_.end(); ++it) {
                if (it->first == result) {
                    res = it->second;
                    completed_.erase(it);
                    if (in_flight_ == result) {
                        in_flight_ = nullptr;
                        in_flight_cb_ = nullptr;
                        in_flight_state_ = nullptr;
                    }
                    found = true;
                    break;
                }
            }
            if (!found && shutdown_) return MF_E_SHUTDOWN;
        }
        if (found) return tt::com_publish_guest_owned(ev, res);
        if (!tt_probe_com_iface(result, 7, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        tt::IUnknown *o = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = result->GetObject(&o); }
        if (ghr < 0 || !o) return E_FAIL;
        refs.hold(o, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_iface(o, 3, true)) return E_FAIL;
        IMFMediaEvent_ *qi_ev = nullptr;
        tt::StackGuid sg_ev(IID_IMFMediaEvent);
        if (!sg_ev) return E_OUTOFMEMORY;
        HRESULT hr;
        { tt::AppCall app; hr = o->QueryInterface(sg_ev, (void **)&qi_ev); }
        if (hr >= 0 && qi_ev)
            refs.hold(qi_ev, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        refs.undo(o);
        if (hr >= 0) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ev), qi_ev)) return E_POINTER;
            if (qi_ev) refs.give(qi_ev);
        }
        return hr;
    }
    HRESULT WINAPI QueueEvent(IMFMediaEvent_ *ev) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaEventQueue_ *>(this));
        /* NULL is queued as it is: GetEvent hands it back with S_OK (Win11 26100) */
        if (ev) {
            if (!tt_probe_com_iface(ev, 3, true)) return E_INVALIDARG;
            { tt::AppCall app; ev->AddRef(); }
            refs.hold(ev, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        }
        IMFAsyncResult_ *r = nullptr;
        IMFMediaEvent_ *ov = nullptr;
        HRESULT ret = S_OK;
        {
            tt::SysvScopedLock l(m_);
            if (shutdown_) {
                ret = MF_E_SHUTDOWN;
            } else {
                size_t cneed = 0;
                if ((waiting_ && (!tt::checked_add(completed_.size(), (size_t)1, &cneed) || !tt::try_vec_grow(completed_, cneed))) ||
                    !tt::try_deque_push_ok(events_)) {
                    ret = E_OUTOFMEMORY;
                } else {
                    events_.push_back(ev);
                    if (ev) refs.give(ev);
                    pthread_cond_broadcast(&c_);
                    r = complete_locked(&ov);
                }
            }
        }
        if (ov) refs.hold(ov, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        if (ov) refs.undo(ov);
        if (ret < 0) return ret;
        if (r) tt_rtwq_invoke_callback_take(r);
        return S_OK;
    }
    HRESULT WINAPI QueueEventParamVar(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) override
    {
        IMFMediaEvent_ *e;
        HRESULT hr = tt_mf_create_media_event(type, ext, status, value, &e);
        if (hr < 0) return hr;
        hr = QueueEvent(e);
        e->Release();
        return hr;
    }
    HRESULT WINAPI QueueEventParamUnk(MediaEventType type, const GUID &ext, HRESULT status, tt::IUnknown *unk) override
    {
        if (unk && !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = unk;
        return QueueEventParamVar(type, ext, status, &pv);
    }
    HRESULT WINAPI Shutdown() override
    {
        tt::SelfPin<EventQueue> self(this);
        tt::CallRefs refs;
        auto *drop = new (std::nothrow) std::vector<IMFMediaEvent_ *>();
        tt::UnwindUndo drop_u(drop, drain_event_vec);
        IMFAsyncResult_ *r = nullptr;
        bool already = false;
        bool oom_fallback = false;
        {
            tt::SysvScopedLock l(m_);
            if (shutdown_) {
                already = true;
            } else {
                shutdown_ = true;
                r = waiting_; waiting_ = nullptr;
                waiting_cb_ = nullptr; waiting_state_ = nullptr;
                in_flight_ = nullptr; in_flight_cb_ = nullptr; in_flight_state_ = nullptr;
                pthread_cond_broadcast(&c_);
                size_t total = 0;
                if (drop && tt::checked_add(events_.size(), completed_.size(), &total) &&
                    tt::try_vec_grow(*drop, total)) {
                    while (!events_.empty()) {
                        drop->push_back(events_.front());
                        events_.pop_front();
                    }
                    for (auto &p : completed_) drop->push_back(p.second);
                    completed_.clear();
                } else {
                    oom_fallback = true;
                }
            }
        }
        if (r) refs.hold(r, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
        if (already) {
            drop_u.end();
            delete drop;
            return S_OK;
        }
        if (drop) {
            while (!drop->empty()) {
                IMFMediaEvent_ *e = drop->back();
                drop->pop_back();
                tt::com_release_safe(e);
            }
            drop_u.end();
            delete drop;
        } else {
            drop_u.end();
        }
        if (oom_fallback) {
            for (;;) {
                IMFMediaEvent_ *e = nullptr;
                bool have = false;
                {
                    tt::SysvScopedLock l(m_);
                    if (!events_.empty()) {
                        e = events_.back();
                        events_.pop_back();
                        have = true;
                    } else if (!completed_.empty()) {
                        e = completed_.back().second;
                        completed_.pop_back();
                        have = true;
                    }
                }
                if (!have) break;
                tt::com_release_safe(e);
            }
        }
        return S_OK;
    }
};
}   /* namespace */

HRESULT tt_mf_create_media_event(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    PROPVARIANT pv_snap = {};
    if (value) {
        if (!tt_probe_peek_copy(&pv_snap, value, sizeof pv_snap)) return E_POINTER;
        value = &pv_snap;
    }
    MediaEvent *e = new (std::nothrow) MediaEvent;
    if (!e) return E_OUTOFMEMORY;
    e->type = type; e->ext = ext; e->status = status;
    if (value && value->vt && prop_copy(&e->value, value) < 0) memset(&e->value, 0, sizeof e->value);
    return tt::com_publish_owned(out, static_cast<IMFMediaEvent_ *>(e), e);
}
static WINAPI HRESULT tt_MFCreateMediaEvent(MediaEventType type, const GUID *ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g = {};
    if (ext && !tt_probe_read_guid(ext, &g)) return E_POINTER;
    return tt_mf_create_media_event(type, g, status, value, out);
}
static WINAPI HRESULT tt_MFCreateEventQueue(IMFMediaEventQueue_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    constexpr size_t eq_probe = sizeof(EventQueue) + 512u + 32u * sizeof(void *);
    EventQueue *q = tt::try_alloc_probe(eq_probe) ? new (std::nothrow) EventQueue : nullptr;
    return tt::com_publish_owned(out, static_cast<IMFMediaEventQueue_ *>(q), q);
}
HRESULT tt_mf_create_event_queue(IMFMediaEventQueue_ **out) { return tt_MFCreateEventQueue(out); }
HRESULT tt_mf_create_attributes(IMFAttributes_ **out) { return tt_MFCreateAttributes(out, 0); }
HRESULT tt_mf_create_async_result(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out) { return tt_MFCreateAsyncResult(obj, cb, state, out); }
HRESULT tt_mf_invoke(IMFAsyncResult_ *r) { return tt_MFInvokeCallback(r); }

extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
namespace {
static void mfplat_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}
struct ThreadWork { void (*fn)(void *); void *ctx; };
WINAPI DWORD thread_thunk(void *p)
{
    ThreadWork *w = (ThreadWork *)p;
    void (*fn)(void *) = w->fn;
    void *ctx = w->ctx;
    delete w;
    tt::UnwindUndo mta_undo((void *)nullptr, mfplat_mta_defer_drop, /*at_end=*/true);
    {
        tt::NoStop ns;
        tt_com_mta_usage(1);
        mta_undo.held((void *)1);
    }
    fn(ctx);
    {
        tt::NoStop ns;
        mta_undo.end();
        tt_com_mta_retire_drop(false);
    }
    tt_com_mta_drain_retired();
    return 0;
}
}
bool tt_mf_thread(void (*fn)(void *), void *ctx)
{
    ThreadWork *w = new (std::nothrow) ThreadWork{ fn, ctx };
    if (!w) return false;
    DWORD err = 0;
    HANDLE h = tt_thread_create_native((void *)thread_thunk, w, &err);
    if (!h) { delete w; return false; }
    if (tt_object *tobj = tt_handle_get(h, TT_OBJ_THREAD)) {
        tt_handle_close_if(h, tobj);
        tt_object_release(tobj);
    }
    return true;
}

/* ================================================================== collections */

namespace {
class Collection final : public tt::Com<Collection, IMFCollection_> {
    struct Slot { DWORD idx; tt_mfattr::UnkBox *box; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    Slot *slots_ = nullptr;   /* sorted by idx; omitted indices are empty gap slots */
    size_t nslots_ = 0, cap_ = 0;
    DWORD count_ = 0;

    bool ensure_cap_locked(size_t need)
    {
        if (need <= cap_) return true;
        size_t ncap = cap_ ? cap_ : 8;
        while (ncap < need) {
            if (ncap > SIZE_MAX / 2) { ncap = need; break; }
            ncap *= 2;
        }
        size_t bytes = 0;
        Slot *nb = nullptr;
        if (tt::checked_mul(ncap, sizeof(Slot), &bytes))
            nb = (Slot *)realloc(slots_, bytes);
        if (!nb && ncap > need && tt::checked_mul(need, sizeof(Slot), &bytes)) {
            nb = (Slot *)realloc(slots_, bytes);
            if (nb) ncap = need;
        }
        if (!nb) return false;
        slots_ = nb;
        cap_ = ncap;
        return true;
    }
    size_t lower_bound_locked(DWORD idx) const
    {
        size_t lo = 0, hi = nslots_;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (slots_[mid].idx < idx) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }
    static HRESULT box_element(tt::IUnknown *e, tt_mfattr::UnkBox **out)
    {
        *out = nullptr;
        if (!e) return S_OK;
        if (!tt_probe_com_iface(e, 3, true)) return E_INVALIDARG;
        auto *box = new (std::nothrow) tt_mfattr::UnkBox(nullptr);
        if (!box) return E_OUTOFMEMORY;
        tt::UnwindUndo box_undo(box, [](void *p) { delete static_cast<tt_mfattr::UnkBox *>(p); });
        { tt::AppCall app; e->AddRef(); }
        box->ptr = e;
        box_undo.end();
        *out = box;
        return S_OK;
    }
    static void drop_unsent_box(tt_mfattr::UnkBox *box)
    {
        if (!box) return;
        tt::IUnknown *u = box->ptr;
        box->ptr = nullptr;
        delete box;
        if (u) tt::com_release_safe(u);
    }
    LONG own_refs_ = 1;
public:
    ~Collection()
    {
        free(slots_);
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Collection *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        while (self->nslots_) {
            tt_mfattr::UnkBox *b = self->slots_[--self->nslots_].box;
            self->slots_[self->nslots_].box = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFCollection }); }
    HRESULT WINAPI GetElementCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt;
        { tt::ScopedLock l(lock_); cnt = count_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetElement(DWORD i, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt_mfattr::UnkBox *b = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (i >= count_) return E_INVALIDARG;
            size_t pos = lower_bound_locked(i);
            if (pos < nslots_ && slots_[pos].idx == i) {
                b = slots_[pos].box;
                if (b) b->pin();
            }
        }
        if (!b || !b->ptr) { if (b) b->unpin(); return E_UNEXPECTED_; }
        tt::UnwindUndo elem_undo(nullptr, [](void *p) {
            if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p));
        });
        tt::UnwindUndo b_undo(b, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<tt_mfattr::UnkBox *>(p)->unpin();
        });
        tt::IUnknown *elem = b->ptr;
        bool ok = tt::com_addref_safe(elem);
        if (ok) elem_undo.held(elem);
        b_undo.end();
        b->unpin();
        if (!ok) return E_UNEXPECTED_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), elem)) {
            elem_undo.end();
            tt::com_release_safe(elem);
            return E_POINTER;
        }
        elem_undo.end();
        return S_OK;
    }
    HRESULT WINAPI AddElement(tt::IUnknown *e) override
    {
        tt_mfattr::UnkBox *box = nullptr;
        HRESULT hr = box_element(e, &box);
        if (hr < 0) return hr;
        bool ok = false;
        {
            tt::SysvScopedLock l(lock_);
            if (count_ < UINT32_MAX && (!box || ensure_cap_locked(nslots_ + 1))) {
                if (box) slots_[nslots_++] = { count_, box };
                count_++;
                ok = true;
            }
        }
        if (!ok) { drop_unsent_box(box); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveElement(DWORD i, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt_mfattr::UnkBox *b = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (i >= count_) return E_INVALIDARG;
            size_t pos = lower_bound_locked(i);
            if (pos < nslots_ && slots_[pos].idx == i) {
                b = slots_[pos].box;
                if (pos + 1 < nslots_)
                    memmove(slots_ + pos, slots_ + pos + 1, (nslots_ - pos - 1) * sizeof(Slot));
                nslots_--;
            }
            for (size_t k = pos; k < nslots_; k++) slots_[k].idx--;
            count_--;
        }
        if (!b) return S_OK;
        tt::CallRefs refs;
        refs.hold(b, [](void *p) { static_cast<tt_mfattr::UnkBox *>(p)->unpin(); });
        tt::IUnknown *elem = b->ptr;
        bool ok = elem && tt::com_addref_safe(elem);
        if (ok) refs.hold(elem, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        refs.undo(b);
        if (ok) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), elem)) return E_POINTER;
            refs.give(elem);
        }
        return S_OK;
    }
    HRESULT WINAPI InsertElementAt(DWORD i, tt::IUnknown *e) override
    {
        tt_mfattr::UnkBox *box = nullptr;
        HRESULT hr = box_element(e, &box);
        if (hr < 0) return hr;
        bool ok = false;
        {
            tt::SysvScopedLock l(lock_);
            if (count_ < UINT32_MAX && i < UINT32_MAX && (!box || ensure_cap_locked(nslots_ + 1))) {
                if (i >= count_) {
                    if (box) slots_[nslots_++] = { i, box };
                    count_ = i + 1;   /* Windows pads the gap with empty slots */
                } else {
                    size_t pos = lower_bound_locked(i);
                    if (box) {
                        if (pos < nslots_)
                            memmove(slots_ + pos + 1, slots_ + pos, (nslots_ - pos) * sizeof(Slot));
                        slots_[pos] = { i, box };
                        nslots_++;
                        for (size_t k = pos + 1; k < nslots_; k++) slots_[k].idx++;
                    } else {
                        for (size_t k = pos; k < nslots_; k++) slots_[k].idx++;
                    }
                    count_++;
                }
                ok = true;
            }
        }
        if (!ok) { drop_unsent_box(box); return E_OUTOFMEMORY; }
        return S_OK;
    }
    struct DrainSlots {
        Slot *slots;
        size_t n;
    };
    [[gnu::noinline, gnu::cold]] static void drain_slots(void *p)
    {
        auto *st = static_cast<DrainSlots *>(p);
        if (!st) return;
        if (!tt_unwind_ending && st->n) {
            tt::UnwindUndo retry(st, drain_slots);
            while (st->n) {
                tt_mfattr::UnkBox *b = st->slots[--st->n].box;
                st->slots[st->n].box = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        free(st->slots);
        delete st;
    }
    HRESULT WINAPI RemoveAllElements() override
    {
        Slot *drop = nullptr;
        size_t drop_n = 0;
        {
            tt::SysvScopedLock l(lock_);
            drop = slots_; drop_n = nslots_;
            slots_ = nullptr; nslots_ = cap_ = 0; count_ = 0;
        }
        if (!drop_n) { free(drop); return S_OK; }
        if (auto *st = new (std::nothrow) DrainSlots{ drop, drop_n }) {
            drain_slots(st);
        } else {
            for (size_t k = 0; k < drop_n; k++) if (drop[k].box) drop[k].box->unpin();
            free(drop);
        }
        return S_OK;
    }
};
}
HRESULT tt_mf_create_collection(IMFCollection_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    Collection *c = new (std::nothrow) Collection;
    return tt::com_publish_owned(out, static_cast<IMFCollection_ *>(c), c);
}
static WINAPI HRESULT tt_MFCreateCollection(IMFCollection_ **out) { return tt_mf_create_collection(out); }

/* ================================================================== audio formats */

namespace {
#pragma pack(push, 1)
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE_ { WAVEFORMATEX_ Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_) == 18 && sizeof(WAVEFORMATEXTENSIBLE_) == 40, "WAVEFORMATEX layouts");
static_assert(alignof(WAVEFORMATEX_) == 1 && alignof(WAVEFORMATEXTENSIBLE_) == 1, "WAVEFORMATEX packing");
const GUID media_subtype_base = { 0, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
}

static WINAPI HRESULT tt_MFInitMediaTypeFromWaveFormatEx(IMFMediaType_ *type, const WAVEFORMATEX_ *wfx, UINT size)
{
    if (!type || !wfx) return E_POINTER;
    /* a whole WAVEFORMATEX (no 16-byte PCMWAVEFORMAT) whose cbSize fits in size (Win11 26100) */
    WAVEFORMATEX_ wfx_s = {};
    if (size < sizeof(WAVEFORMATEX_) || !tt_peek_copy(&wfx_s, wfx, sizeof(wfx_s)))
        return E_INVALIDARG;
    WORD cb_extra = wfx_s.cbSize;
    if (cb_extra > size - sizeof(WAVEFORMATEX_))
        return E_INVALIDARG;
    if (!tt_probe_com_iface(type, 27, true)) return E_INVALIDARG;
    GUID sub = media_subtype_base;
    sub.d1 = wfx_s.wFormatTag;
    bool ext = wfx_s.wFormatTag == 0xFFFE /* WAVE_FORMAT_EXTENSIBLE */;
    WAVEFORMATEXTENSIBLE_ ext_s = {};
    if (ext) {
        if (cb_extra < sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_) ||
            size < sizeof(WAVEFORMATEXTENSIBLE_) || !tt_peek_copy(&ext_s, wfx, sizeof(ext_s)))
            return E_INVALIDARG;
        sub = ext_s.SubFormat;
    }
    size_t extra = ext ? 0 : cb_extra;
    tt::BoxVec<BYTE> extra_b;
    if (extra) {
        if (!extra_b.v || !tt::try_vec_grow(*extra_b.v, extra)) return E_OUTOFMEMORY;
        extra_b.v->resize(extra);
        if (!tt_peek_copy(extra_b.v->data(), (const BYTE *)(wfx + 1), extra))
            return E_INVALIDARG;
    }
    { tt::AppCall app; type->DeleteAllItems(); }
    if (mf_set_guid(type, MF_MT_MAJOR_TYPE, MFMediaType_Audio) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_set_guid(type, MF_MT_SUBTYPE, sub) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_set_u32(type, MF_MT_AUDIO_NUM_CHANNELS, wfx_s.nChannels) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_set_u32(type, MF_MT_AUDIO_SAMPLES_PER_SECOND, wfx_s.nSamplesPerSec) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    /* zero rates, alignments and sizes and valid bits equal to the sample size are left out (Win11 26100) */
    if (wfx_s.nAvgBytesPerSec && mf_set_u32(type, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, wfx_s.nAvgBytesPerSec) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (wfx_s.nBlockAlign && mf_set_u32(type, MF_MT_AUDIO_BLOCK_ALIGNMENT, wfx_s.nBlockAlign) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (wfx_s.wBitsPerSample && mf_set_u32(type, MF_MT_AUDIO_BITS_PER_SAMPLE, wfx_s.wBitsPerSample) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (ext) {
        if (ext_s.wValidBitsPerSample && ext_s.wValidBitsPerSample != wfx_s.wBitsPerSample &&
            mf_set_u32(type, MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, ext_s.wValidBitsPerSample) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (mf_set_u32(type, MF_MT_AUDIO_CHANNEL_MASK, ext_s.dwChannelMask) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    } else if (mf_set_u32(type, MF_MT_AUDIO_PREFER_WAVEFORMATEX, 1) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if ((guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float)) &&
        mf_set_u32(type, MF_MT_ALL_SAMPLES_INDEPENDENT, 1) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (extra && mf_set_blob(type, MF_MT_USER_DATA, extra_b.v->data(), (UINT)extra) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_MFCreateWaveFormatExFromMFMediaType(IMFMediaType_ *type, WAVEFORMATEX_ **out, UINT *size, UINT flags)
{
    if (!type || !out) return E_INVALIDARG;
    if (size && !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
    if (!tt_poke(out, (WAVEFORMATEX_ *)nullptr)) return E_POINTER;
    if (!tt_probe_com_iface(type, 16, true)) return E_INVALIDARG;
    GUID major, sub;
    HRESULT hr = mf_get_guid(type, MF_MT_MAJOR_TYPE, &major);
    if (hr < 0) return hr;
    if (!guid_eq(major, MFMediaType_Audio)) return E_INVALIDARG;
    hr = mf_get_guid(type, MF_MT_SUBTYPE, &sub);
    if (hr < 0) return hr;
    UINT ch = 0, rate = 0, bits = 0, align = 0, bytes = 0, mask = 0, valid = 0;
    bool has_mask = false, has_valid = false;
    UINT user = 0;
    if (mf_get_u32(type, MF_MT_AUDIO_NUM_CHANNELS, &ch) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_get_u32(type, MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_get_u32(type, MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    /* absent alignment / byte rate stay 0 (Win11 26100) */
    if (mf_get_u32(type, MF_MT_AUDIO_BLOCK_ALIGNMENT, &align) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (mf_get_u32(type, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &bytes) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    hr = mf_get_u32(type, MF_MT_AUDIO_CHANNEL_MASK, &mask);
    if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    has_mask = hr >= 0;
    hr = mf_get_u32(type, MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &valid);
    if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    has_valid = hr >= 0;
    if (mf_get_blob_size(type, MF_MT_USER_DATA, &user) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    /* WAVEFORMATEXTENSIBLE only when asked or needed: more than two channels, a mask other than the plain
     * mono/stereo one, or valid bits other than the sample size (Win11 26100: a stereo PCM type is a WAVEFORMATEX) */
    bool extensible = (flags & 1 /* MFWaveFormatExConvertFlag_ForceExtensible */) || ch > 2 ||
                      (has_mask && mask != (ch == 1 ? 0x4u : 0x3u)) || (has_valid && valid != bits);
    if (memcmp(&sub.d2, &media_subtype_base.d2, sizeof(GUID) - 4) != 0 || sub.d1 > 0xFFFF) extensible = true;
    if (!extensible && user > 0xFFFFu) return E_INVALIDARG;
    UINT n = extensible ? sizeof(WAVEFORMATEXTENSIBLE_) : (UINT)sizeof(WAVEFORMATEX_) + user;
    WAVEFORMATEX_ *w = (WAVEFORMATEX_ *)co_alloc(n);
    if (!w) return E_OUTOFMEMORY;
    memset(w, 0, n);
    w->nChannels = (WORD)ch; w->nSamplesPerSec = rate; w->nAvgBytesPerSec = bytes; w->nBlockAlign = (WORD)align; w->wBitsPerSample = (WORD)bits;
    if (extensible) {
        WAVEFORMATEXTENSIBLE_ *x = (WAVEFORMATEXTENSIBLE_ *)w;
        w->wFormatTag = 0xFFFE; w->cbSize = sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_);
        x->wValidBitsPerSample = (WORD)(has_valid ? valid : bits);
        if (!mask) mask = ch == 1 ? 0x4 : ch == 2 ? 0x3 : ch == 6 ? 0x3F : ch == 8 ? 0x63F : (ch >= 32 ? 0xFFFFFFFFu : (1u << ch) - 1);
        x->dwChannelMask = mask;
        memcpy((BYTE *)w + offsetof(WAVEFORMATEXTENSIBLE_, SubFormat), &sub, sizeof sub);
    } else {
        w->wFormatTag = (WORD)sub.d1;
        w->cbSize = (WORD)user;
        if (user) {
            tt::UnwindUndo w_undo(w, [](void *p) { tt_CoTaskMemFree(p); });
            HRESULT bhr = mf_get_blob(type, MF_MT_USER_DATA, (BYTE *)(w + 1), user, nullptr);
            w_undo.end();
            if (bhr == E_OUTOFMEMORY) { tt_CoTaskMemFree(w); return E_OUTOFMEMORY; }
        }
    }
    UINT prev_sz = 0;
    bool have_prev_sz = size && tt_probe_peek_copy(&prev_sz, size, sizeof(prev_sz));
    if (size && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), n)) { tt_CoTaskMemFree(w); return E_POINTER; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), w)) {
        if (have_prev_sz) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), prev_sz);
        tt_CoTaskMemFree(w);
        return E_POINTER;
    }
    return S_OK;
}

const void *WINAPI MediaType::GetFormat()
{
    GUID major;
    void *f = nullptr;
    UINT size = 0;
    if (GetGUID(MF_MT_MAJOR_TYPE, &major) < 0) return nullptr;
    if (major == MFMediaType_Video) tt_mf_video_format(this, &f, &size);
    else if (major == MFMediaType_Audio) tt_MFCreateWaveFormatExFromMFMediaType(this, (WAVEFORMATEX_ **)&f, &size, 0);
    if (!f) return nullptr;
    const void *res = f;
    void *drop = nullptr;
    {
        tt::CallLock l(&lock_);
        if (!formats_.empty() && formats_.back().second == size && !memcmp(formats_.back().first, f, size)) {
            res = formats_.back().first;
            drop = f;
        } else if (!tt::try_vec_grow(formats_, formats_.size() + 1)) {
            res = nullptr;
            drop = f;
        } else {
            formats_.emplace_back(f, size);
        }
    }
    if (drop) tt_CoTaskMemFree(drop);
    return res;
}

/* ================================================================== MFT registration */

static void reg_path(const GUID &clsid, WCHAR *out, size_t n, const char *prefix, const GUID *cat)
{
    char b[256], cg[40], g[40];
    tt_guid_format_a(clsid, g, sizeof g, true, true);
    if (cat) {
        tt_guid_format_a(*cat, cg, sizeof cg, true, true);
        snprintf(b, sizeof b, "%s\\%s\\%s", prefix, cg, g);
    } else snprintf(b, sizeof b, "%s\\%s", prefix, g);
    tt_utf8_to_utf16(b, -1, out, (int)n);
}
struct MFT_REGISTER_TYPE_INFO_ { GUID guidMajorType, guidSubtype; };
static WINAPI HRESULT tt_MFTRegister(GUID clsid, GUID category, const WCHAR *name, UINT flags, UINT nin, const MFT_REGISTER_TYPE_INFO_ *in,
                                     UINT nout, const MFT_REGISTER_TYPE_INFO_ *out, IMFAttributes_ *attrs)
{
    (void)attrs;
    size_t name_bytes = 0, in_bytes = 0, out_bytes = 0;
    std::u16string name_snap;
    bool oom = false;
    if (name) {
        if (!tt_peek_guest_wstr(name, name_snap, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt::checked_mul(name_snap.size() + 1u, sizeof(WCHAR), &name_bytes) || name_bytes > UINT32_MAX)
            return E_INVALIDARG;
    }
    std::vector<MFT_REGISTER_TYPE_INFO_> in_snap, out_snap;
    if (nin && in) {
        if (!tt::checked_mul((size_t)nin, sizeof(*in), &in_bytes) || in_bytes > UINT32_MAX) return E_INVALIDARG;
        if (!tt::try_vec_grow(in_snap, nin)) return E_OUTOFMEMORY;
        in_snap.resize(nin);
        if (!tt_probe_peek_copy(in_snap.data(), in, in_bytes)) return E_POINTER;
    }
    if (nout && out) {
        if (!tt::checked_mul((size_t)nout, sizeof(*out), &out_bytes) || out_bytes > UINT32_MAX) return E_INVALIDARG;
        if (!tt::try_vec_grow(out_snap, nout)) return E_OUTOFMEMORY;
        out_snap.resize(nout);
        if (!tt_probe_peek_copy(out_snap.data(), out, out_bytes)) return E_POINTER;
    }
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    create_t create = (create_t)MFPLAT_BUILTIN("advapi32", "RegCreateKeyExW");
    set_t setv = (set_t)MFPLAT_BUILTIN("advapi32", "RegSetValueExW");
    close_t closek = (close_t)MFPLAT_BUILTIN("advapi32", "RegCloseKey");
    WCHAR path[512];
    HANDLE k = nullptr;
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    LONG cr = create ? create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr) : 5;
    if (cr) return (cr == 5 || cr == 19) ? (HRESULT)0x80070005 : (HRESULT)(0x80070000 | (cr & 0xFFFF));   /* E_ACCESSDENIED on ro/denied HKLM */
    static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 }, out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 },
                       flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
    if (name) setv(k, nullptr, 0, 1 /* REG_SZ */, (const BYTE *)name_snap.c_str(), (DWORD)name_bytes);
    if (!in_snap.empty()) setv(k, in_types, 0, 3 /* REG_BINARY */, (const BYTE *)in_snap.data(), (DWORD)in_bytes);
    if (!out_snap.empty()) setv(k, out_types, 0, 3, (const BYTE *)out_snap.data(), (DWORD)out_bytes);
    setv(k, flagsv, 0, 4 /* REG_DWORD */, (const BYTE *)&flags, 4);
    closek(k);
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms\\Categories", &category);
    if (!create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) closek(k);
    return S_OK;
}
static WINAPI HRESULT tt_MFTUnregister(GUID clsid)
{
    typedef LONG (WINAPI *del_t)(HANDLE, const WCHAR *);
    del_t del = (del_t)MFPLAT_BUILTIN("advapi32", "RegDeleteTreeW");
    WCHAR path[512];
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    LONG r = del ? del((HANDLE)(ULONG_PTR)0x80000002, path) : 2;
    return r == 0 ? S_OK : (HRESULT)(0x80070000 | (r & 0xFFFF));
}

/* ================================================================== the legacy IMediaBuffer (DMOs) */

namespace {
class LegacyBuffer final : public tt::Com<LegacyBuffer, IMediaBuffer_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFMediaBuffer_ *buf_; DWORD offset_;
    BYTE *locked_ = nullptr;
    bool is_locked_ = false;
public:
    LegacyBuffer(IMFMediaBuffer_ *b, DWORD off) : buf_(b), offset_(off) {}   /* adopts caller's pre-retained ref */
    ~LegacyBuffer() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<LegacyBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (self->is_locked_) {
            self->is_locked_ = false;
            IMFMediaBuffer_ *b = self->buf_;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b && tt_probe_com_iface(b, 5, true)) { tt::AppCall app; b->Unlock(); }
        }
        if (IMFMediaBuffer_ *b = self->buf_) {
            self->buf_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(b);
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMediaBuffer });
    }
    HRESULT WINAPI SetLength(DWORD len) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMediaBuffer_ *>(this));
        DWORD max = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf_->GetMaxLength(&max); }
        if (hr < 0) return hr;
        if (offset_ > max || len > max - offset_) return E_INVALIDARG;
        tt::AppCall app;
        return buf_->SetCurrentLength(len + offset_);
    }
    HRESULT WINAPI GetMaxLength(DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMediaBuffer_ *>(this));
        DWORD max = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf_->GetMaxLength(&max); }
        if (hr < 0) return hr;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), max > offset_ ? max - offset_ : (DWORD)0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetBufferAndLength(BYTE **data, DWORD *len) override
    {
        if (!data && !len) return E_POINTER;
        if (data && !tt_mem_writable(data, sizeof(*data))) return E_POINTER;
        if (len && !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        if (data && !tt_poke(data, (BYTE *)nullptr)) return E_POINTER;
        if (len && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), 0)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMediaBuffer_ *>(this));
        BYTE *base = nullptr;
        if (data) {
            bool already = false;
            {
                tt::SysvScopedLock l(lock_);
                already = is_locked_;
                base = locked_;
            }
            if (!already) {
                BYTE *p = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = buf_->Lock(&p, nullptr, nullptr); }
                if (hr < 0) return hr;
                bool extra = false;
                {
                    tt::SysvScopedLock l(lock_);
                    if (!is_locked_) {
                        locked_ = p;
                        is_locked_ = true;
                        base = p;
                    } else {
                        base = locked_;
                        extra = true;
                    }
                }
                if (extra && tt_probe_com_iface(buf_, 5, true)) { tt::AppCall app; buf_->Unlock(); }
            }
        }
        DWORD cur = 0;
        if (len) {
            HRESULT hr;
            { tt::AppCall app; hr = buf_->GetCurrentLength(&cur); }
            if (hr < 0) return hr;
        }
        if (data && !base && offset_) return E_INVALIDARG;
        DWORD out_len = cur > offset_ ? cur - offset_ : (DWORD)0;
        BYTE *out_data = data ? (base + offset_) : nullptr;
        if ((len && !tt_mem_writable(len, sizeof(*len))) ||
            (data && !tt_mem_writable(data, sizeof(*data))))
            return E_POINTER;
        bool wrote_len = false;
        if (len) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), out_len)) return E_POINTER;
            wrote_len = true;
        }
        if (data && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), out_data)) {
            if (wrote_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), 0);
            return E_POINTER;
        }
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_MFCreateLegacyMediaBufferOnMFMediaBuffer(IMFSample_ *sample, IMFMediaBuffer_ *buf, DWORD offset, IMediaBuffer_ **out)
{
    (void)sample;
    if (!buf || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(buf, 8, true)) return E_INVALIDARG;
    DWORD max = 0;
    HRESULT hr;
    { tt::AppCall app; hr = buf->GetMaxLength(&max); }
    if (hr < 0) return hr;
    if (offset > max) return E_INVALIDARG;
    tt::CallRefs refs;
    { tt::AppCall app; buf->AddRef(); }
    refs.hold(buf, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
    LegacyBuffer *lb = new (std::nothrow) LegacyBuffer(buf, offset);
    if (!lb) return E_OUTOFMEMORY;
    refs.give(buf);
    return tt::com_publish_owned(out, static_cast<IMediaBuffer_ *>(lb), lb);
}

namespace {
/* IMFMediaBuffer slice over [offset, offset + len) of an existing IMFMediaBuffer */
class BufferWrapper final : public tt::Com<BufferWrapper, IMFMediaBuffer_> {
    LONG own_refs_ = 1;
    IMFMediaBuffer_ *inner_;
    DWORD offset_, max_, cur_;
public:
    BufferWrapper(IMFMediaBuffer_ *b, DWORD off, DWORD len) : inner_(b), offset_(off), max_(len), cur_(len) {}   /* adopts caller's pre-retained ref */
    ~BufferWrapper() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BufferWrapper *>(p);
        if (!self || tt_unwind_ending) return;
        IMFMediaBuffer_ *in = self->inner_;
        self->inner_ = nullptr;
        delete self;
        if (in) tt::com_release_safe(in);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaBuffer }); }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data || !tt_mem_writable(data, sizeof(*data))) return E_POINTER;
        if (max && !tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        if (cur && !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaBuffer_ *>(this));
        BYTE *base = nullptr;
        DWORD imax = 0, icur = 0;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->Lock(&base, &imax, &icur); }
        if (hr < 0) return hr;
        tt::UnwindUndo lk_undo(inner_, [](void *p) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(p)->Unlock(); });
        if ((!base && (offset_ || max_)) || offset_ > imax || max_ > imax - offset_) {
            lk_undo.end();
            { tt::AppCall app; inner_->Unlock(); }
            return E_INVALIDARG;
        }
        BYTE *out_data = base + offset_;
        DWORD prev_max = 0, prev_cur = 0;
        bool have_max = max && tt_peek_copy(&prev_max, max, sizeof(prev_max));
        bool have_cur = cur && tt_peek_copy(&prev_cur, cur, sizeof(prev_cur));
        bool ok = tt_mem_writable(data, sizeof(*data)) &&
                  (!max || tt_mem_writable(max, sizeof(*max))) &&
                  (!cur || tt_mem_writable(cur, sizeof(*cur)));
        bool wrote_max = false, wrote_cur = false;
        if (ok && max) { ok = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), max_); wrote_max = ok; }
        if (ok && cur) { ok = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cur), cur_); wrote_cur = ok; }
        if (ok) ok = tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), out_data);
        if (!ok) {
            if (wrote_cur && have_cur) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cur), prev_cur);
            if (wrote_max && have_max) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), prev_max);
            lk_undo.end();
            { tt::AppCall app; inner_->Unlock(); }
            return E_POINTER;
        }
        lk_undo.end();
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { tt::AppCall app; return inner_->Unlock(); }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { return (len && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), cur_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { return (len && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), max_)) ? S_OK : E_POINTER; }
};

constexpr uint32_t MF_ATTR_STREAM_MAGIC = 0x41464D54u;   /* "TMFA" */
constexpr DWORD MF_ATTR_SER_UNKNOWN_BYREF = 1u;

HRESULT stm_write_all(IStream_ *s, const void *buf, ULONG cb)
{
    if (!cb) return S_OK;
    return tt_istream_write_exact(s, buf, cb, nullptr, E_FAIL);
}
HRESULT stm_read_all(IStream_ *s, void *buf, ULONG cb)
{
    if (!cb) return S_OK;
    return tt_istream_read_exact(s, buf, cb, nullptr, E_FAIL);
}
HRESULT stm_read_guest_buf(IStream_ *s, uint32_t cb, BYTE **out)
{
    *out = nullptr;
    if (!cb) return S_OK;
    tt::TryBuf tb;
    HRESULT hr = tt_istream_read_all(s, tb, cb);
    if (hr < 0) return hr;
    if (tb.size() != cb) return E_FAIL;
    BYTE *buf = (BYTE *)tt_heap_alloc(cb, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, tb.data(), cb);
    *out = buf;
    return S_OK;
}

typedef HRESULT (WINAPI *co_marshal_t)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *co_unmarshal_t)(IStream_ *, const GUID &, void **);
typedef HRESULT (WINAPI *co_release_marshal_t)(IStream_ *);
static void *g_co_marshal_slot, *g_co_unmarshal_slot, *g_co_rel_marshal_slot;

void release_marshaled_unk(const void *data, size_t size)
{
    if (!data || size <= 4) return;
    auto co_rel = (co_release_marshal_t)tt_cached_builtin(&g_co_rel_marshal_slot, "ole32", "CoReleaseMarshalData");
    if (!co_rel) return;
    IStream_ *ms = tt_create_memory_stream();
    if (!ms) return;
    if (stm_write_all(ms, (const BYTE *)data + 4, (ULONG)(size - 4)) >= 0) {
        (void)tt_istream_seek(ms, 0, 0 /* STREAM_SEEK_SET */);
        co_rel(ms);
    }
    ms->Release();
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateMediaBufferWrapper(IMFMediaBuffer_ *buf, DWORD offset, DWORD len, IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!buf) return E_POINTER;
    if (!tt_probe_com_iface(buf, 8, true)) return E_INVALIDARG;
    DWORD cur = 0, max = 0;
    HRESULT hr;
    { tt::AppCall app; hr = buf->GetCurrentLength(&cur); }
    if (hr < 0) return hr;
    { tt::AppCall app; hr = buf->GetMaxLength(&max); }
    if (hr < 0) return hr;
    DWORD bound = cur < max ? cur : max;
    if (offset > bound || len > bound - offset) return E_INVALIDARG;
    tt::CallRefs refs;
    { tt::AppCall app; buf->AddRef(); }
    refs.hold(buf, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
    BufferWrapper *bw = new (std::nothrow) BufferWrapper(buf, offset, len);
    if (!bw) return E_OUTOFMEMORY;
    refs.give(buf);
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(bw), bw);
}

static WINAPI HRESULT tt_MFSerializeAttributesToStream(IMFAttributes_ *attr, DWORD options, IStream_ *stm)
{
    if (!attr || !stm) return E_POINTER;
    if (options & ~MF_ATTR_SER_UNKNOWN_BYREF) return E_INVALIDARG;
    if (!tt_probe_com_iface(attr, 32, true) || !tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG;

    struct SerItem {
        GUID key = {};
        uint32_t vt = 0;
        BYTE *data = nullptr;
        size_t size = 0;
        tt::IUnknown *unk = nullptr;
        SerItem() = default;
        SerItem(SerItem &&o) noexcept
            : key(o.key), vt(o.vt), data(o.data), size(o.size), unk(o.unk)
        { o.data = nullptr; o.size = 0; o.unk = nullptr; }
        ~SerItem() { free(data); }
        bool set_copy(const void *p, size_t n)
        {
            free(data); data = nullptr; size = 0;
            if (!n) return true;
            data = (BYTE *)malloc(n);
            if (!data) return false;
            memcpy(data, p, n);
            size = n;
            return true;
        }
    };
    struct SerState {
        std::vector<SerItem> items;
        std::vector<tt::IUnknown *> deferred_release;
        tt::IUnknown *oom_unk = nullptr;
        bool marshaled_live = false;
        void drain_deferred()
        {
            if (tt::IUnknown *u = oom_unk) {
                oom_unk = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(u);
            }
            while (!deferred_release.empty()) {
                tt::IUnknown *u = deferred_release.back();
                deferred_release.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (u) tt::com_release_safe(u);
            }
        }
        static void destroy(void *p)
        {
            auto *st = static_cast<SerState *>(p);
            if (!st) return;
            if (!tt_unwind_ending && (st->oom_unk || !st->deferred_release.empty() || !st->items.empty())) {
                tt::UnwindUndo retry(st, destroy, false, true);
                st->drain_deferred();
                while (!st->items.empty()) {
                    SerItem &back = st->items.back();
                    if (st->marshaled_live && back.vt == VT_UNKNOWN && back.size >= 4 && back.data) {
                        BYTE *d = back.data;
                        size_t sz = back.size;
                        back.data = nullptr;
                        back.size = 0;
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt::UnwindUndo d_u(d, free, false, true);
                        release_marshaled_unk(d, sz);
                        d_u.end();
                        free(d);
                        continue;
                    }
                    tt::IUnknown *u = back.unk;
                    back.unk = nullptr;
                    st->items.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (u) tt::com_release_safe(u);
                }
                retry.end();
            }
            delete st;
        }
    };
    tt::CallRefs refs;
    SerState *st = new (std::nothrow) SerState;
    if (!st) return E_OUTOFMEMORY;
    refs.hold(st, SerState::destroy);

    HRESULT hr;
    { tt::AppCall app; hr = attr->LockStore(); }
    if (hr < 0) return hr;
    refs.hold(attr, [](void *p) { tt::AppCall app; static_cast<IMFAttributes_ *>(p)->UnlockStore(); });

    UINT total = 0;
    { tt::AppCall app; hr = attr->GetCount(&total); }
    if (hr < 0) return hr;

    for (UINT i = 0; i < total && hr >= 0; i++) {
        GUID key = {};
        PROPVARIANT pv = {};
        { tt::AppCall app; hr = attr->GetItemByIndex(i, &key, &pv); }
        if (hr < 0) break;
        SerItem it;
        it.key = key;
        it.vt = pv.vt;
        bool keep = true;
        bool clear_pv = true;
        switch (pv.vt) {
        case VT_UI4:
            if (!it.set_copy(&pv.ulVal, 4)) { hr = E_OUTOFMEMORY; keep = false; }
            break;
        case VT_UI8:
            if (!it.set_copy(&pv.uhVal, 8)) { hr = E_OUTOFMEMORY; keep = false; }
            break;
        case VT_R8:
            if (!it.set_copy(&pv.dblVal, 8)) { hr = E_OUTOFMEMORY; keep = false; }
            break;
        case VT_CLSID: {
            if (!pv.puuid) { keep = false; break; }
            GUID g = {};
            if (!tt_peek_copy(&g, pv.puuid, 16)) { hr = E_INVALIDARG; keep = false; clear_pv = false; break; }
            if (!it.set_copy(&g, 16)) { hr = E_OUTOFMEMORY; keep = false; }
            break;
        }
        case VT_LPWSTR: {
            size_t max_w = (UINT32_MAX - 4u) / sizeof(WCHAR);
            size_t wlen = 0;
            if (pv.pwszVal) {
                if (!tt_safe_wcsnlen(pv.pwszVal, max_w, &wlen)) {
                    hr = E_INVALIDARG; keep = false; clear_pv = false; break;
                }
                if (wlen >= max_w) {
                    hr = E_INVALIDARG; keep = false; break;
                }
            }
            size_t cb = (wlen + 1) * sizeof(WCHAR);
            uint32_t cb32 = (uint32_t)cb;
            it.data = (BYTE *)malloc(size_t(4) + cb);
            if (!it.data) { hr = E_OUTOFMEMORY; keep = false; break; }
            memcpy(it.data, &cb32, 4);
            if (wlen && !tt_peek_copy(it.data + 4, pv.pwszVal, wlen * sizeof(WCHAR))) {
                hr = E_INVALIDARG; keep = false; clear_pv = false; break;
            }
            WCHAR nul = 0;
            memcpy(it.data + 4 + wlen * sizeof(WCHAR), &nul, sizeof(WCHAR));
            it.size = size_t(4) + cb;
            break;
        }
        case VT_VECTOR | VT_UI1: {
            uint32_t cb32 = pv.blob.cbSize;
            if (cb32 > UINT32_MAX - 4u || (cb32 > 0 && (!pv.blob.pBlobData || !tt_mem_readable(pv.blob.pBlobData, cb32)))) {
                hr = E_INVALIDARG; keep = false;
                if (pv.blob.pBlobData && tt_mem_readable(pv.blob.pBlobData, 1)) pv.blob.cbSize = 0;
                else clear_pv = false;
                break;
            }
            size_t cb = cb32;
            it.data = (BYTE *)malloc(size_t(4) + cb);
            if (!it.data) { hr = E_OUTOFMEMORY; keep = false; break; }
            memcpy(it.data, &cb32, 4);
            if (cb && !tt_peek_copy(it.data + 4, pv.blob.pBlobData, cb)) {
                hr = E_INVALIDARG; keep = false; clear_pv = false; break;
            }
            it.size = size_t(4) + cb;
            break;
        }
        case VT_UNKNOWN:
            /* Take ownership of punkVal so Release/CoMarshalInterface never run while holding LockStore. */
            if (pv.punkVal) {
                tt::IUnknown *u = (tt::IUnknown *)pv.punkVal;
                pv.vt = VT_EMPTY;
                pv.punkVal = nullptr;
                if (options & MF_ATTR_SER_UNKNOWN_BYREF) {
                    it.unk = u;
                } else if (!tt::try_vec_grow(st->deferred_release, st->deferred_release.size() + 1u)) {
                    st->oom_unk = u;
                    hr = E_OUTOFMEMORY;
                    keep = false;
                } else {
                    st->deferred_release.push_back(u);
                    keep = false;
                }
            } else {
                keep = false;
            }
            break;
        default:
            keep = false;
            break;
        }
        if (clear_pv) tt_PropVariantClear(&pv);
        if (keep) {
            if (!tt::try_vec_grow(st->items, st->items.size() + 1u)) {
                if (it.unk) { st->oom_unk = it.unk; it.unk = nullptr; }
                hr = E_OUTOFMEMORY;
                break;
            }
            st->items.push_back(std::move(it));
        }
    }
    refs.undo(attr);
    st->drain_deferred();
    if (hr < 0) return hr;

    /* Marshal VT_UNKNOWN via standard COM marshaling (never raw pointer bytes). */
    st->marshaled_live = true;
    for (auto &it : st->items) {
        if (it.vt != VT_UNKNOWN) continue;
        auto co_marshal = (co_marshal_t)tt_cached_builtin(&g_co_marshal_slot, "ole32", "CoMarshalInterface");
        if (!co_marshal) { hr = E_FAIL; break; }
        IStream_ *ms = tt_create_memory_stream();
        if (!ms) { hr = E_OUTOFMEMORY; break; }
        refs.hold(ms);
        hr = co_marshal(ms, IID_IUnknown, it.unk, 3 /* MSHCTX_INPROC */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        if (hr >= 0) {
            uint64_t end = 0;
            hr = tt_istream_seek(ms, 0, 2 /* STREAM_SEEK_END */, &end);
            if (hr >= 0 && (end == 0 || end > UINT32_MAX - 4u)) hr = E_FAIL;
            if (hr >= 0) {
                uint32_t cb32 = (uint32_t)end;
                it.data = (BYTE *)malloc(size_t(4) + (size_t)cb32);
                if (!it.data) { hr = E_OUTOFMEMORY; }
                else {
                    memcpy(it.data, &cb32, 4);
                    hr = tt_istream_seek(ms, 0, 0 /* STREAM_SEEK_SET */);
                    if (hr >= 0) hr = stm_read_all(ms, it.data + 4, cb32);
                    if (hr >= 0) it.size = size_t(4) + (size_t)cb32;
                }
                if (hr < 0) {
                    (void)tt_istream_seek(ms, 0, 0);
                    auto co_rel = (co_release_marshal_t)tt_cached_builtin(&g_co_rel_marshal_slot, "ole32", "CoReleaseMarshalData");
                    if (co_rel) co_rel(ms);
                    free(it.data); it.data = nullptr; it.size = 0;
                }
            }
        }
        refs.undo(ms);
        if (hr < 0) break;
    }

    if (hr >= 0) {
        uint32_t hdr[2] = { MF_ATTR_STREAM_MAGIC, (uint32_t)st->items.size() };
        hr = stm_write_all(stm, hdr, sizeof hdr);
        for (size_t i = 0; i < st->items.size() && hr >= 0; i++) {
            const auto &it = st->items[i];
            hr = stm_write_all(stm, &it.key, sizeof(GUID));
            if (hr >= 0) hr = stm_write_all(stm, &it.vt, sizeof(it.vt));
            if (hr >= 0 && it.size) hr = stm_write_all(stm, it.data, (ULONG)it.size);
        }
        if (hr >= 0) st->marshaled_live = false;
    }
    return hr;
}

static WINAPI HRESULT tt_MFDeserializeAttributesFromStream(IMFAttributes_ *attr, DWORD options, IStream_ *stm)
{
    if (!tt_mf_started()) return MF_E_NOT_INITIALIZED;
    if (!attr || !stm) return E_POINTER;
    if (options & ~MF_ATTR_SER_UNKNOWN_BYREF) return E_INVALIDARG;
    if (!tt_probe_com_iface(attr, 30, true) || !tt_probe_com_iface(stm, 4, true)) return E_INVALIDARG;

    uint32_t hdr[2] = {};
    HRESULT hr = stm_read_all(stm, hdr, sizeof hdr);
    if (hr < 0) return hr;
    if (hdr[0] != MF_ATTR_STREAM_MAGIC) return E_FAIL;

    /* Read and validate the entire stream before modifying attr, so invalid/truncated input leaves attr intact. */
    struct DeserItem {
        GUID key = {};
        uint32_t vt = 0;
        UINT u32 = 0;
        ULONGLONG u64 = 0;
        double dbl = 0;
        GUID guid = {};
        WCHAR *wstr = nullptr;
        BYTE *blob = nullptr;
        uint32_t blob_len = 0;
        tt::IUnknown *unk = nullptr;
        DeserItem() = default;
        DeserItem(DeserItem &&o) noexcept
            : key(o.key), vt(o.vt), u32(o.u32), u64(o.u64), dbl(o.dbl), guid(o.guid),
              wstr(o.wstr), blob(o.blob), blob_len(o.blob_len), unk(o.unk)
        { o.wstr = nullptr; o.blob = nullptr; o.blob_len = 0; o.unk = nullptr; }
        ~DeserItem() { tt_heap_free(wstr); tt_heap_free(blob); }
    };
    struct DeserState {
        std::vector<DeserItem> items;
        static void destroy(void *p)
        {
            auto *ds = static_cast<DeserState *>(p);
            if (!ds) return;
            if (!tt_unwind_ending && !ds->items.empty()) {
                tt::UnwindUndo retry(ds, destroy, false, true);
                while (!ds->items.empty()) {
                    tt::IUnknown *u = ds->items.back().unk;
                    ds->items.back().unk = nullptr;
                    ds->items.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (u) tt::com_release_safe(u);
                }
                retry.end();
            }
            delete ds;
        }
    };
    tt::CallRefs refs;
    auto *dstate = new (std::nothrow) DeserState();
    if (!dstate) return E_OUTOFMEMORY;
    refs.hold(dstate, DeserState::destroy);
    auto *items = &dstate->items;
    for (uint32_t i = 0; i < hdr[1] && hr >= 0; i++) {
        DeserItem it;
        hr = stm_read_all(stm, &it.key, sizeof it.key);
        if (hr < 0) break;
        hr = stm_read_all(stm, &it.vt, sizeof it.vt);
        if (hr < 0) break;
        switch (it.vt) {
        case VT_UI4:
            hr = stm_read_all(stm, &it.u32, 4);
            break;
        case VT_UI8:
            hr = stm_read_all(stm, &it.u64, 8);
            break;
        case VT_R8:
            hr = stm_read_all(stm, &it.dbl, 8);
            break;
        case VT_CLSID:
            hr = stm_read_all(stm, &it.guid, 16);
            break;
        case VT_LPWSTR: {
            uint32_t cb = 0;
            hr = stm_read_all(stm, &cb, 4);
            if (hr < 0) break;
            if (cb < 2 || (cb & 1)) { hr = E_FAIL; break; }
            BYTE *wb = nullptr;
            hr = stm_read_guest_buf(stm, cb, &wb);
            if (hr >= 0) {
                it.wstr = (WCHAR *)wb;
                it.wstr[cb / 2 - 1] = 0;
            }
            break;
        }
        case VT_VECTOR | VT_UI1: {
            uint32_t cb = 0;
            hr = stm_read_all(stm, &cb, 4);
            if (hr < 0) break;
            if (cb) {
                hr = stm_read_guest_buf(stm, cb, &it.blob);
                if (hr >= 0) it.blob_len = cb;
            }
            break;
        }
        case VT_UNKNOWN: {
            if (!(options & MF_ATTR_SER_UNKNOWN_BYREF)) { hr = E_FAIL; break; }
            uint32_t cb = 0;
            hr = stm_read_all(stm, &cb, 4);
            if (hr < 0) break;
            if (cb == 0) { hr = E_FAIL; break; }
            BYTE *mb = nullptr;
            hr = stm_read_guest_buf(stm, cb, &mb);
            if (hr >= 0) {
                refs.hold(mb, tt_heap_free);
                auto co_unmarshal = (co_unmarshal_t)tt_cached_builtin(&g_co_unmarshal_slot, "ole32", "CoUnmarshalInterface");
                if (!co_unmarshal) { hr = E_FAIL; }
                else {
                    IStream_ *ms = tt_create_memory_stream();
                    if (!ms) { hr = E_OUTOFMEMORY; }
                    else {
                        refs.hold(ms);
                        hr = stm_write_all(ms, mb, cb);
                        tt::IUnknown *u = nullptr;
                        if (hr >= 0) {
                            (void)tt_istream_seek(ms, 0, 0 /* STREAM_SEEK_SET */);
                            hr = co_unmarshal(ms, IID_IUnknown, (void **)&u);
                        }
                        refs.undo(ms);
                        if (hr >= 0) it.unk = u;
                    }
                }
                refs.undo(mb);
            }
            break;
        }
        default:
            hr = E_FAIL;
            break;
        }
        if (hr >= 0) {
            if (!tt::try_vec_grow(*items, items->size() + 1u)) {
                if (tt::IUnknown *u = it.unk) { it.unk = nullptr; tt::com_release_safe(u); }
                hr = E_OUTOFMEMORY;
                break;
            }
            items->push_back(std::move(it));
        }
    }
    if (hr < 0) return hr;

    tt::GuestScratch<BYTE> empty_b;
    if (!empty_b) return E_OUTOFMEMORY;
    tt::UnwindUndo eb_undo(empty_b.heap ? empty_b.get() : nullptr, tt_heap_free, false);
    { tt::AppCall app; hr = attr->LockStore(); }
    if (hr < 0) { eb_undo.end(); return hr; }
    refs.hold(attr, [](void *p) { tt::AppCall app; static_cast<IMFAttributes_ *>(p)->UnlockStore(); });
    {
        tt::AppCall app;
        attr->DeleteAllItems();
        for (const auto &it : *items) {
            switch (it.vt) {
            case VT_UI4: hr = attr->SetUINT32(it.key, it.u32); break;
            case VT_UI8: hr = attr->SetUINT64(it.key, it.u64); break;
            case VT_R8: hr = attr->SetDouble(it.key, it.dbl); break;
            case VT_CLSID: hr = attr->SetGUID(it.key, it.guid); break;
            case VT_LPWSTR: hr = attr->SetString(it.key, it.wstr); break;
            case VT_VECTOR | VT_UI1: hr = attr->SetBlob(it.key, it.blob_len ? it.blob : empty_b.get(), it.blob_len); break;
            case VT_UNKNOWN: hr = attr->SetUnknown(it.key, it.unk); break;
            }
            if (hr < 0) break;
        }
    }
    refs.undo(attr);
    eb_undo.end();
    return hr;
}

/* ================================================================== propsys: PropVariantTo* */

static WINAPI TT_NOSP HRESULT pv_to_i64(const PROPVARIANT *p, LONGLONG *out, bool *unsigned_big);
static WINAPI __attribute__((noinline, cold)) HRESULT pv_to_i64_slow(const PROPVARIANT *p, LONGLONG *out, bool *unsigned_big)
{
    if (p->vt & VT_VECTOR) {
        /* Windows converts a one-element vector like its element; any other count is a type mismatch */
        static const unsigned char sz[] = { 0, 0, 2, 4, 4, 8, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 1, 2, 4, 8, 8, 4, 4 };
        USHORT base = p->vt & VT_TYPEMASK;
        size_t n = base == VT_LPWSTR ? sizeof(WCHAR *) : base < sizeof sz ? sz[base] : 0;
        NTSTATUS pst;
        if (p->vt != (VT_VECTOR | base) || !n || p->blob.cbSize != 1 || !p->blob.pBlobData || !tt_probe_read_range(p->blob.pBlobData, n, &pst))
            return (HRESULT)0x80028ca0;
        PROPVARIANT e = {};
        e.vt = base;
        if (!tt_probe_peek_copy(&e.uhVal, p->blob.pBlobData, n)) return (HRESULT)0x80028ca0;
        return pv_to_i64(&e, out, unsigned_big);
    }
    switch (p->vt) {
    case VT_R4: case VT_R8: {
        double d = p->vt == VT_R4 ? p->fltVal : p->dblVal;
        if (isnan(d) || d >= 9.2233720368547758e18 || d < -9.2233720368547758e18) return (HRESULT)0x80070216;   /* HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) */
        /* Banker's rounding (round-half-to-even), independent of the thread's FP rounding mode */
        if (d >= 4503599627370496.0 || d <= -4503599627370496.0) {
            *out = (LONGLONG)d;
        } else {
            double f = floor(d), rem = d - f;
            LONGLONG iv = (LONGLONG)f;
            *out = (rem > 0.5 || (rem == 0.5 && (iv & 1))) ? iv + 1 : iv;
        }
        return S_OK;
    }
    case VT_LPWSTR:
    case VT_BSTR: {
        std::u16string ws;
        bool oom = false;
        if (!p->pwszVal || !tt_peek_guest_wstr(p->pwszVal, ws, false, &oom))
            return oom ? E_OUTOFMEMORY : (HRESULT)0x80028ca0;   /* TYPE_E_TYPEMISMATCH */
        char *s = tt_w2u(reinterpret_cast<const WCHAR *>(ws.c_str()), -1), *end = nullptr;
        if (!s) return E_OUTOFMEMORY;
        const char *p0 = s;
        if (*p0 == '+' || *p0 == '-') p0++;
        int base = (p0[0] == '0' && (p0[1] == 'x' || p0[1] == 'X')) ? 16 : 10;
        tt::KeepErrno ke;
        errno = 0;
        long long v = strtoll(s, &end, base);
        int er = errno;
        bool ok = end && end != s && !*end;
        if (ok && er == ERANGE) {
            if (v == LLONG_MAX) {
                char *end2 = nullptr;
                errno = 0;
                unsigned long long uv = strtoull(s, &end2, base);
                if (errno == 0 && end2 && end2 != s && !*end2) {
                    free(s);
                    *out = (LONGLONG)uv;
                    *unsigned_big = true;
                    return S_OK;
                }
            }
            free(s);
            return (HRESULT)0x80070216;
        }
        free(s);
        if (!ok) return (HRESULT)0x80028ca0;   /* TYPE_E_TYPEMISMATCH */
        *out = v;
        return S_OK;
    }
    }
    return (HRESULT)0x80028ca0; /* TYPE_E_TYPEMISMATCH */
}
static WINAPI TT_NOSP HRESULT pv_to_i64(const PROPVARIANT *p, LONGLONG *out, bool *unsigned_big)
{
    *unsigned_big = false;
    switch (p->vt) {
    case VT_EMPTY: *out = 0; return S_OK;
    case VT_I1: *out = (signed char)p->ulVal; return S_OK;
    case VT_UI1: *out = (unsigned char)p->ulVal; return S_OK;
    case VT_I2: *out = (short)p->ulVal; return S_OK;
    case VT_UI2: *out = (unsigned short)p->ulVal; return S_OK;
    case VT_I4: case VT_INT: *out = p->lVal; return S_OK;
    case VT_UI4: case VT_UINT: *out = p->ulVal; return S_OK;
    case VT_I8: *out = p->hVal; return S_OK;
    case VT_UI8: *out = (LONGLONG)p->uhVal; *unsigned_big = p->uhVal > 0x7FFFFFFFFFFFFFFFull; return S_OK;
    case VT_BOOL: *out = p->boolVal; return S_OK;
    }
    return pv_to_i64_slow(p, out, unsigned_big);
}
static WINAPI TT_NOSP HRESULT tt_PropVariantToInt64(const PROPVARIANT *p, LONGLONG *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(&pv, &v, &big);
    if (hr < 0) return hr;
    if (big) return (HRESULT)0x80070216;
    return tt_probe_poke_copy(out, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
}
static WINAPI TT_NOSP HRESULT tt_PropVariantToUInt64(const PROPVARIANT *p, ULONGLONG *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    if (pv.vt == VT_UI8) return tt_probe_poke_copy(out, &pv.uhVal, sizeof(pv.uhVal)) ? S_OK : E_INVALIDARG;
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(&pv, &v, &big);
    if (hr < 0) return hr;
    if (!big && v < 0) return (HRESULT)0x80070216;
    ULONGLONG uv = (ULONGLONG)v;
    return tt_probe_poke_copy(out, &uv, sizeof(uv)) ? S_OK : E_INVALIDARG;
}
static WINAPI TT_NOSP HRESULT tt_PropVariantToInt32(const PROPVARIANT *p, LONG *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 0)) return E_INVALIDARG;
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(&pv, &v, &big);
    if (hr < 0) return hr;
    if (big || v < -2147483648LL || v > 2147483647LL) return (HRESULT)0x80070216;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)(LONG)v) ? S_OK : E_INVALIDARG;
}
static WINAPI TT_NOSP HRESULT tt_PropVariantToUInt32(const PROPVARIANT *p, ULONG *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 0)) return E_INVALIDARG;
    ULONGLONG v = 0;
    if (pv.vt == VT_UI8) {
        v = pv.uhVal;
    } else {
        bool big; LONGLONG iv;
        HRESULT hr = pv_to_i64(&pv, &iv, &big);
        if (hr < 0) return hr;
        if (!big && iv < 0) return (HRESULT)0x80070216;
        v = (ULONGLONG)iv;
    }
    if (v > 0xFFFFFFFFull) return (HRESULT)0x80070216;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)(ULONG)v) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_PropVariantToDouble(const PROPVARIANT *p, double *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    double res = 0;
    if (pv.vt == VT_R8) { res = pv.dblVal; return tt_probe_poke_copy(out, &res, sizeof(res)) ? S_OK : E_INVALIDARG; }
    if (pv.vt == VT_R4) { res = pv.fltVal; return tt_probe_poke_copy(out, &res, sizeof(res)) ? S_OK : E_INVALIDARG; }
    if (pv.vt == VT_UI8) { res = (double)pv.uhVal; return tt_probe_poke_copy(out, &res, sizeof(res)) ? S_OK : E_INVALIDARG; }
    if (pv.vt == VT_LPWSTR || pv.vt == VT_BSTR) {
        std::u16string ws;
        bool oom = false;
        if (!pv.pwszVal || !tt_peek_guest_wstr(pv.pwszVal, ws, false, &oom))
            return oom ? E_OUTOFMEMORY : (HRESULT)0x80028ca0;
        char *s = tt_w2u(reinterpret_cast<const WCHAR *>(ws.c_str()), -1), *end = nullptr;
        if (!s) return E_OUTOFMEMORY;
        tt::KeepErrno ke;
        double d = strtod(s, &end);
        bool ok = end && end != s && !*end;
        free(s);
        if (!ok) return (HRESULT)0x80028ca0;
        return tt_probe_poke_copy(out, &d, sizeof(d)) ? S_OK : E_INVALIDARG;
    }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(&pv, &v, &big);
    if (hr < 0) return hr;
    res = big ? (double)(ULONGLONG)v : (double)v;
    return tt_probe_poke_copy(out, &res, sizeof(res)) ? S_OK : E_INVALIDARG;
}
static HRESULT parse_bool_ascii(const char *s, BOOL *out)
{
    if (!s || !*s) return (HRESULT)0x80020005; /* DISP_E_TYPEMISMATCH */
    if (!strcmp(s, "#TRUE#")) { *out = TRUE; return S_OK; }
    if (!strcmp(s, "#FALSE#")) { *out = FALSE; return S_OK; }
    if (!strcasecmp(s, "true")) { *out = TRUE; return S_OK; }
    if (!strcasecmp(s, "false")) { *out = FALSE; return S_OK; }
    const char *p = s;
    if (*p == '+' || *p == '-') p++;
    if (*p < '0' || *p > '9') return (HRESULT)0x80020005;
    bool nz = false;
    while (*p >= '0' && *p <= '9') { if (*p != '0') nz = true; p++; }
    if (*p != 0) return (HRESULT)0x80020005;
    *out = nz ? TRUE : FALSE;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToBoolean(const PROPVARIANT *p, BOOL *out)
{
    PROPVARIANT pv{};
    if (!p || !out || !tt_probe_peek_copy(&pv, p, sizeof(pv)) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), FALSE)) return E_INVALIDARG;
    if (pv.vt == VT_BOOL) {
        BOOL b = (pv.boolVal == (SHORT)-1) ? TRUE : FALSE;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)b) ? S_OK : E_INVALIDARG;
    }
    if (pv.vt == VT_LPWSTR || pv.vt == VT_BSTR) {
        std::u16string ws;
        bool oom = false;
        if (!pv.pwszVal || !tt_peek_guest_wstr(pv.pwszVal, ws, false, &oom))
            return oom ? E_OUTOFMEMORY : (HRESULT)0x80020005;
        char *s = tt_w2u(reinterpret_cast<const WCHAR *>(ws.c_str()), -1);
        if (!s) return E_OUTOFMEMORY;
        BOOL b = FALSE;
        HRESULT hr = parse_bool_ascii(s, &b);
        free(s);
        if (hr < 0) return hr;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)b) ? S_OK : E_INVALIDARG;
    }
    if (pv.vt == VT_LPSTR) {
        const char *psz = (const char *)pv.punkVal;
        std::string as;
        bool oom = false;
        if (!psz || !tt_peek_guest_astr(psz, as, false, &oom))
            return oom ? E_OUTOFMEMORY : (HRESULT)0x80020005;
        BOOL b = FALSE;
        HRESULT hr = parse_bool_ascii(as.c_str(), &b);
        if (hr < 0) return hr;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)b) ? S_OK : E_INVALIDARG;
    }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(&pv, &v, &big);
    if (hr < 0) return hr;
    BOOL b = (v != 0 || big) ? TRUE : FALSE;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)b) ? S_OK : E_INVALIDARG;
}

namespace tt_mf_ps {
struct IPropertyStore_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

static void clear_pv(PROPVARIANT *pv) { tt_PropVariantClear(pv); }
static HRESULT copy_pv(PROPVARIANT *dst, const PROPVARIANT *src) { return tt_PropVariantCopy(dst, src); }

class MFPropertyStore final : public tt::Com<MFPropertyStore, IPropertyStore_> {
    struct Holder {
        LONG refs = 1;
        PROPVARIANT val{};
        ~Holder() { clear_pv(&val); }
        void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
        static void drop_cb(void *p) { if (p) static_cast<Holder *>(p)->drop(); }
    };
    struct Entry {
        PROPERTYKEY key{};
        Holder *val = nullptr;
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> items_;
public:
    ~MFPropertyStore() { for (auto &e : items_) if (e.val) e.val->drop(); items_.clear(); pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IPropertyStore_mf) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IPropertyStore_ *>(this), static_cast<IPropertyStore_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(DWORD))) return E_INVALIDARG;
        DWORD cnt;
        { tt::ScopedLock l(mu_); cnt = (DWORD)items_.size(); }
        if (!tt_probe_poke_copy(cProps, &cnt, sizeof(cnt))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(PROPERTYKEY))) return E_INVALIDARG;
        PROPERTYKEY k{};
        {
            tt::ScopedLock l(mu_);
            if (iProp >= items_.size()) return E_INVALIDARG;
            k = items_[iProp].key;
        }
        if (!tt_probe_poke_copy(pkey, &k, sizeof(k))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(PROPVARIANT))) return E_INVALIDARG;
        PROPVARIANT z{};
        if (!tt_probe_poke_copy(pv, &z, sizeof(z))) return E_POINTER;
        PROPERTYKEY k{};
        if (!key || !tt_probe_peek_copy(&k, key, sizeof(k))) return S_FALSE;
        Holder *snap = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            for (const auto &e : items_) {
                if (e.key == k) { snap = e.val; if (snap) snap->grab(); break; }
            }
        }
        if (!snap) return S_FALSE;
        tt::UnwindUndo snap_u(snap, Holder::drop_cb, false);
        HRESULT hr = copy_pv(pv, &snap->val);
        snap_u.end();
        snap->drop();
        return hr;
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        PROPERTYKEY k{};
        if (!key || !tt_probe_peek_copy(&k, key, sizeof(k)) || !pv || !tt_mem_readable(pv, sizeof(PROPVARIANT)))
            return E_INVALIDARG;
        tt::SelfPin<MFPropertyStore> pin(this);
        Holder *holder = new (std::nothrow) Holder;
        if (!holder) return E_OUTOFMEMORY;
        tt::UnwindUndo holder_u(holder, Holder::drop_cb, false);
        HRESULT hr = copy_pv(&holder->val, pv);
        if (hr < 0) { holder_u.end(); holder->drop(); return hr; }
        Holder *old = nullptr;
        bool full = false;
        {
            tt::SysvScopedLock l(mu_);
            for (auto &e : items_) {
                if (e.key == k) {
                    old = e.val;
                    e.val = holder;
                    holder = nullptr;
                    break;
                }
            }
            if (holder) {
                if (!tt::try_vec_grow(items_, items_.size() + 1)) full = true;
                else { items_.push_back({ k, holder }); holder = nullptr; }
            }
        }
        holder_u.end();
        if (old) old->drop();
        if (holder) holder->drop();
        return full ? E_OUTOFMEMORY : S_OK;
    }
    HRESULT WINAPI Commit() override { return E_NOTIMPL; }
};
}   /* namespace tt_mf_ps */

static WINAPI HRESULT tt_CreatePropertyStore(void **store)
{
    if (!store || !tt_poke(store, (void *)nullptr)) return E_INVALIDARG;
    auto *ps = new (std::nothrow) tt_mf_ps::MFPropertyStore;
    if (!ps) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(store, static_cast<tt_mf_ps::IPropertyStore_ *>(ps))) {
        ps->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ================================================================== plugin control (IMFPluginControl) */

namespace {
struct PreferredPlugin {
    DWORD type;
    std::vector<WCHAR> selector;   /* NUL-terminated */
    GUID clsid;
};
struct DisabledPlugin {
    DWORD type;
    GUID clsid;
};
pthread_mutex_t plugin_lock = PTHREAD_MUTEX_INITIALIZER;
size_t disabled_plugin_count = 0;

WINAPI __attribute__((noinline)) std::vector<PreferredPlugin> &preferred_plugins()
{
    alignas(std::vector<PreferredPlugin>) static unsigned char buf[sizeof(std::vector<PreferredPlugin>)];
    static auto *v = new (buf) std::vector<PreferredPlugin>;
    return *v;
}
WINAPI __attribute__((noinline)) std::vector<DisabledPlugin> &disabled_plugins()
{
    alignas(std::vector<DisabledPlugin>) static unsigned char buf[sizeof(std::vector<DisabledPlugin>)];
    static auto *v = new (buf) std::vector<DisabledPlugin>;
    return *v;
}

bool valid_plugin_type(DWORD type) { return type <= 2 || type == (DWORD)-1; }
WCHAR pc_lower(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }
bool pc_selector_eq(const WCHAR *a, const WCHAR *b)
{
    while (*a && *b) {
        if (pc_lower(*a) != pc_lower(*b)) return false;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

class PluginControl final : public tt::Com<PluginControl, IMFPluginControl_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFPluginControl }); }
    HRESULT WINAPI GetPreferredClsid(DWORD type, const WCHAR *selector, GUID *clsid) override
    {
        if (!clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
        if (!valid_plugin_type(type) || !selector) return E_INVALIDARG;
        std::u16string sel_u16;
        bool oom = false;
        if (!tt_peek_guest_wstr(selector, sel_u16, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        if (sel_u16.empty()) return E_INVALIDARG;
        GUID found;
        bool ok = false;
        {
            tt::SysvScopedLock l(plugin_lock);
            for (const auto &e : preferred_plugins())
                if (e.type == type && pc_selector_eq(e.selector.data(), (const WCHAR *)sel_u16.c_str())) {
                    found = e.clsid;
                    ok = true;
                    break;
                }
        }
        if (!ok) return MF_E_NOT_FOUND;
        if (!tt_poke_copy(clsid, &found, sizeof(GUID))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetPreferredClsidByIndex(DWORD type, DWORD index, WCHAR **selector, GUID *clsid) override
    {
        if (!selector || !clsid || !tt_mem_writable(selector, sizeof(*selector)) || !tt_mem_writable(clsid, sizeof(GUID)))
            return E_POINTER;
        if (!tt_poke(selector, (WCHAR *)nullptr)) return E_POINTER;
        if (!valid_plugin_type(type)) return E_INVALIDARG;
        std::vector<WCHAR> sel;
        GUID found;
        bool ok = false, oom = false;
        {
            tt::SysvScopedLock l(plugin_lock);
            DWORD cur = 0;
            for (const auto &e : preferred_plugins()) {
                if (e.type != type) continue;
                if (cur++ == index) {
                    if (!tt::try_vec_grow(sel, e.selector.size())) { oom = true; break; }
                    sel.assign(e.selector.begin(), e.selector.end());
                    found = e.clsid;
                    ok = true;
                    break;
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!ok) return (HRESULT)0x80070103;   /* HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS) */
        WCHAR *dup = tt_co_wcsdup(sel.data());
        if (!dup) return E_OUTOFMEMORY;
        if (!tt_mem_writable(clsid, sizeof(GUID)) || !tt_mem_writable(selector, sizeof(*selector))) {
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        GUID prev_clsid{};
        bool have_prev = tt_peek_copy(&prev_clsid, clsid, sizeof(GUID));
        if (!tt_poke_copy(clsid, &found, sizeof(GUID))) {
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(selector), dup)) {
            if (have_prev) tt_poke_copy(clsid, &prev_clsid, sizeof(GUID));
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetPreferredClsid(DWORD type, const WCHAR *selector, const GUID *clsid) override
    {
        if (!valid_plugin_type(type) || !selector) return E_INVALIDARG;
        std::u16string sel_u16;
        bool oom = false;
        if (!tt_peek_guest_wstr(selector, sel_u16, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        if (sel_u16.empty()) return E_INVALIDARG;
        GUID g = {};
        if (clsid) {
            if (!tt_peek_copy(&g, clsid, sizeof(GUID))) return E_POINTER;
        }
        std::vector<WCHAR> sel;
        if (!tt::try_vec_grow(sel, sel_u16.size() + 1u)) return E_OUTOFMEMORY;
        sel.resize(sel_u16.size() + 1u);
        memcpy(sel.data(), sel_u16.data(), sel_u16.size() * sizeof(WCHAR));
        sel[sel_u16.size()] = 0;
        tt::SysvScopedLock l(plugin_lock);
        auto &prefs = preferred_plugins();
        for (size_t i = 0; i < prefs.size(); i++) {
            if (prefs[i].type == type && pc_selector_eq(prefs[i].selector.data(), sel.data())) {
                if (!clsid) prefs.erase(prefs.begin() + (ptrdiff_t)i);
                else prefs[i].clsid = g;
                return S_OK;
            }
        }
        if (!clsid) return S_OK;
        if (!tt::try_vec_grow(prefs, prefs.size() + 1)) return E_OUTOFMEMORY;
        PreferredPlugin p;
        p.type = type;
        p.selector = std::move(sel);
        p.clsid = g;
        prefs.push_back(std::move(p));
        return S_OK;
    }
    HRESULT WINAPI IsDisabled(DWORD type, const GUID *clsid) override
    {
        GUID g;
        if (!clsid || !tt_peek_copy(&g, clsid, sizeof g)) return E_POINTER;
        if (!valid_plugin_type(type)) return E_INVALIDARG;
        if (!__atomic_load_n(&disabled_plugin_count, __ATOMIC_ACQUIRE)) return MF_E_NOT_FOUND;
        tt::SysvScopedLock l(plugin_lock);
        for (const auto &e : disabled_plugins())
            if (e.type == type && guid_eq(e.clsid, g)) return S_OK;
        return MF_E_NOT_FOUND;
    }
    HRESULT WINAPI GetDisabledByIndex(DWORD type, DWORD index, GUID *clsid) override
    {
        if (!clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
        if (!valid_plugin_type(type)) return E_INVALIDARG;
        GUID found;
        bool ok = false;
        {
            tt::SysvScopedLock l(plugin_lock);
            DWORD cur = 0;
            for (const auto &e : disabled_plugins()) {
                if (e.type != type) continue;
                if (cur++ == index) {
                    found = e.clsid;
                    ok = true;
                    break;
                }
            }
        }
        if (!ok) return (HRESULT)0x80070103;   /* HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS) */
        if (!tt_poke_copy(clsid, &found, sizeof(GUID))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetDisabled(DWORD type, const GUID *clsid, BOOL disable) override
    {
        GUID g;
        if (!clsid || !tt_peek_copy(&g, clsid, sizeof g)) return E_POINTER;
        if (!valid_plugin_type(type)) return E_INVALIDARG;
        tt::SysvScopedLock l(plugin_lock);
        auto &dis = disabled_plugins();
        for (size_t i = 0; i < dis.size(); i++) {
            if (dis[i].type == type && guid_eq(dis[i].clsid, g)) {
                if (!disable) {
                    dis.erase(dis.begin() + (ptrdiff_t)i);
                    __atomic_store_n(&disabled_plugin_count, dis.size(), __ATOMIC_RELEASE);
                }
                return S_OK;
            }
        }
        if (disable) {
            if (!tt::try_vec_grow(dis, dis.size() + 1)) return E_OUTOFMEMORY;
            dis.push_back({ type, g });
            __atomic_store_n(&disabled_plugin_count, dis.size(), __ATOMIC_RELEASE);
        }
        return S_OK;
    }
};
}   /* namespace */

bool tt_mf_plugin_is_disabled(DWORD plugin_type, const GUID &clsid)
{
    if (!__atomic_load_n(&disabled_plugin_count, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock l(plugin_lock);
    for (const auto &e : disabled_plugins())
        if (e.type == plugin_type && guid_eq(e.clsid, clsid)) return true;
    return false;
}

static WINAPI HRESULT tt_MFGetPluginControl(IMFPluginControl_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    PluginControl *pc = new (std::nothrow) PluginControl;
    return tt::com_publish_owned(out, static_cast<IMFPluginControl_ *>(pc), pc);
}

/* ================================================================== D3D12 synchronization object */

namespace tt_mfplat_com {
struct IMFD3D12SynchronizationObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SignalEventOnFinalResourceRelease(HANDLE hEvent) = 0;
    virtual HRESULT WINAPI Reset() = 0;
};
struct IMFD3D12SynchronizationObjectCommands_ : tt::IUnknown {
    virtual HRESULT WINAPI EnqueueResourceReady(void *producer_queue) = 0;
    virtual HRESULT WINAPI EnqueueResourceReadyWait(void *consumer_queue) = 0;
    virtual HRESULT WINAPI SignalEventOnResourceReady(HANDLE hEvent) = 0;
    virtual HRESULT WINAPI EnqueueResourceRelease(void *consumer_queue) = 0;
};
} // namespace tt_mfplat_com

namespace {
using tt_mfplat_com::IMFD3D12SynchronizationObject_;
using tt_mfplat_com::IMFD3D12SynchronizationObjectCommands_;
TT_GUID(IID_IMFD3D12SynchronizationObject_, 0x802302b0, 0x82de, 0x45e1, 0xb4, 0x21, 0xf1, 0x9e, 0xe5, 0xbd, 0xaf, 0x23);
TT_GUID(IID_IMFD3D12SynchronizationObjectCommands_, 0x09d0f835, 0x92ff, 0x4e53, 0x8e, 0xfa, 0x40, 0xfa, 0xa5, 0x51, 0xf2, 0x33);
TT_GUID(IID_ID3D12Fence_, 0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);

/* ID3D12Device::CreateFence = slot 36, ID3D12CommandQueue::Signal = 14, Wait = 15,
 * ID3D12Fence::GetCompletedValue = 8, SetEventOnCompletion = 9 */
inline HRESULT d3d12_create_fence(void *dev, UINT64 init, UINT flags, void **out)
{
    tt::StackGuid iid(IID_ID3D12Fence_);
    if (!iid) return E_OUTOFMEMORY;
    tt::AppCall app;
    return tt_d3d::call<HRESULT>(dev, 36, init, flags, iid.ptr(), out);
}
inline HRESULT d3d12_queue_signal(void *q, void *fence, UINT64 val)
{ tt::AppCall app; return tt_d3d::call<HRESULT>(q, 14, fence, val); }
inline HRESULT d3d12_queue_wait(void *q, void *fence, UINT64 val)
{ tt::AppCall app; return tt_d3d::call<HRESULT>(q, 15, fence, val); }
inline UINT64 d3d12_fence_completed(void *fence)
{ tt::AppCall app; return tt_d3d::call<UINT64>(fence, 8); }
inline HRESULT d3d12_fence_set_event(void *fence, UINT64 val, HANDLE ev)
{ tt::AppCall app; return tt_d3d::call<HRESULT>(fence, 9, val, ev); }

class D3D12SyncObject;
class D3D12SyncCommands final : public IMFD3D12SynchronizationObjectCommands_ {
    D3D12SyncObject *o_;
public:
    explicit D3D12SyncCommands(D3D12SyncObject *o) : o_(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnqueueResourceReady(void *producer_queue) override;
    HRESULT WINAPI EnqueueResourceReadyWait(void *consumer_queue) override;
    HRESULT WINAPI SignalEventOnResourceReady(HANDLE hEvent) override;
    HRESULT WINAPI EnqueueResourceRelease(void *consumer_queue) override;
};

class D3D12SyncObject final : public tt::Com<D3D12SyncObject, IMFD3D12SynchronizationObject_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    D3D12SyncCommands cmds_{ this };
    void *dev_ = nullptr;
    void *ready_fence_ = nullptr;
    void *release_fence_ = nullptr;
    UINT64 ready_val_ = 1;
    UINT64 release_val_ = 0;
    UINT64 release_next_ = 0;
    bool ready_enqueued_ = false;

    LONG dso_refs_ = 1;
    D3D12SyncObject(void *dev, void *ready_fence, void *release_fence)
        : dev_(dev), ready_fence_(ready_fence), release_fence_(release_fence) {}
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<D3D12SyncObject *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            if (auto *x = self->ready_fence_) { self->ready_fence_ = nullptr; tt::com_release_safe(tt_d3d::unk(x)); }
            if (auto *x = self->release_fence_) { self->release_fence_ = nullptr; tt::com_release_safe(tt_d3d::unk(x)); }
            if (auto *x = self->dev_) { self->dev_ = nullptr; tt::com_release_safe(tt_d3d::unk(x)); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(D3D12SyncObject *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&dso_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&dso_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~D3D12SyncObject()
    {
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (guid_eq(g, IID_IMFD3D12SynchronizationObjectCommands_)) { AddRef(); return tt_com_qi_publish_ref(out, &cmds_, static_cast<IMFD3D12SynchronizationObject_ *>(this)); }
        return qi(g, out, { &IID_IMFD3D12SynchronizationObject_ });
    }
    HRESULT WINAPI SignalEventOnFinalResourceRelease(HANDLE hEvent) override
    {
        if (!hEvent || hEvent == INVALID_HANDLE_VALUE) return E_INVALIDARG;
        UINT64 val;
        { tt::SysvScopedLock l(lock_); val = release_val_; }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        return d3d12_fence_set_event(release_fence_, val, hEvent);
    }
    HRESULT WINAPI Reset() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        UINT64 rcomp = d3d12_fence_completed(ready_fence_);
        UINT64 relcomp = d3d12_fence_completed(release_fence_);
        if (rcomp == ~(UINT64)0 || relcomp == ~(UINT64)0) return (HRESULT)0x887A0005;   /* DXGI_ERROR_DEVICE_REMOVED */
        {
            tt::SysvScopedLock l(lock_);
            if (ready_enqueued_ || rcomp >= ready_val_) {
                ready_val_ = (rcomp >= ready_val_ ? rcomp : ready_val_) + 1;
                ready_enqueued_ = false;
            }
            if (relcomp > release_val_) release_val_ = relcomp;
            if (relcomp > release_next_) release_next_ = relcomp;
        }
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP D3D12SyncCommands::QueryInterface(const GUID &iid, void **out) { return o_->QueryInterface(iid, out); }
ULONG WINAPI D3D12SyncCommands::AddRef() { return o_->AddRef(); }
ULONG WINAPI D3D12SyncCommands::Release() { return o_->Release(); }
HRESULT WINAPI D3D12SyncCommands::EnqueueResourceReady(void *producer_queue)
{
    if (!producer_queue) return E_POINTER;
    if (!tt_probe_com_slots(producer_queue, { 14 }, false)) return E_INVALIDARG;
    UINT64 val;
    { tt::SysvScopedLock l(o_->lock_); val = o_->ready_val_; }
    tt::CallRefs refs;
    o_->AddRef();
    refs.hold(o_);
    HRESULT hr = d3d12_queue_signal(producer_queue, o_->ready_fence_, val);
    if (hr >= 0) {
        tt::SysvScopedLock l(o_->lock_);
        if (o_->ready_val_ == val) o_->ready_enqueued_ = true;
    }
    return hr;
}
HRESULT WINAPI D3D12SyncCommands::EnqueueResourceReadyWait(void *consumer_queue)
{
    if (!consumer_queue) return E_POINTER;
    if (!tt_probe_com_slots(consumer_queue, { 15 }, false)) return E_INVALIDARG;
    UINT64 val;
    { tt::SysvScopedLock l(o_->lock_); val = o_->ready_val_; }
    tt::CallRefs refs;
    o_->AddRef();
    refs.hold(o_);
    return d3d12_queue_wait(consumer_queue, o_->ready_fence_, val);
}
HRESULT WINAPI D3D12SyncCommands::SignalEventOnResourceReady(HANDLE hEvent)
{
    if (!hEvent || hEvent == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    UINT64 val;
    { tt::SysvScopedLock l(o_->lock_); val = o_->ready_val_; }
    tt::CallRefs refs;
    o_->AddRef();
    refs.hold(o_);
    return d3d12_fence_set_event(o_->ready_fence_, val, hEvent);
}
HRESULT WINAPI D3D12SyncCommands::EnqueueResourceRelease(void *consumer_queue)
{
    if (!consumer_queue) return E_POINTER;
    if (!tt_probe_com_slots(consumer_queue, { 14 }, false)) return E_INVALIDARG;
    UINT64 next;
    { tt::SysvScopedLock l(o_->lock_); next = ++o_->release_next_; }
    tt::CallRefs refs;
    o_->AddRef();
    refs.hold(o_);
    HRESULT hr = d3d12_queue_signal(consumer_queue, o_->release_fence_, next);
    if (hr >= 0) {
        tt::SysvScopedLock l(o_->lock_);
        if (next > o_->release_val_) o_->release_val_ = next;
    }
    return hr;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateD3D12SynchronizationObject(tt::IUnknown *device, const GUID *riid, void **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    if (!device) return E_INVALIDARG;
    if (!out || !riid) return E_POINTER;
    GUID iid = {};
    if (!tt_probe_read_guid(riid, &iid)) return E_POINTER;
    if (!tt_probe_com_iface(device, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    void *d3d12_dev = nullptr;
    tt::StackGuid sg_d3d12(IID_ID3D12Device);
    if (!sg_d3d12) return E_OUTOFMEMORY;
    HRESULT hr;
    { tt::AppCall app; hr = device->QueryInterface(sg_d3d12, &d3d12_dev); }
    if (hr < 0 || !d3d12_dev) return hr < 0 ? hr : E_NOINTERFACE;
    refs.hold(d3d12_dev, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
    if (!tt_probe_com_slots(d3d12_dev, { 36 }, false)) return E_INVALIDARG;
    void *ready_fence = nullptr, *release_fence = nullptr;
    hr = d3d12_create_fence(d3d12_dev, 0, 0, &ready_fence);
    if (ready_fence) refs.hold(ready_fence, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
    if (hr >= 0) {
        hr = d3d12_create_fence(d3d12_dev, 0, 0, &release_fence);
        if (release_fence) refs.hold(release_fence, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
    }
    if (hr < 0 || !ready_fence || !release_fence ||
        !tt_probe_com_slots(ready_fence, { 8, 9 }, false) ||
        !tt_probe_com_slots(release_fence, { 8, 9 }, false)) {
        return hr < 0 ? hr : E_FAIL;
    }
    D3D12SyncObject *obj = new (std::nothrow) D3D12SyncObject(d3d12_dev, ready_fence, release_fence);
    if (!obj) return E_OUTOFMEMORY;
    refs.give(release_fence);
    refs.give(ready_fence);
    refs.give(d3d12_dev);
    hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

TT_EXPORTS("mfplat", mfplat,
    TT_X(MFStartup), TT_X(MFShutdown), TT_X(MFLockPlatform), TT_X(MFUnlockPlatform), TT_X(MFCreateAttributes), TT_X(MFCreateMediaType),
    TT_X(MFCreateSample), TT_X(MFCreateTrackedSample), TT_X(MFCreateMemoryBuffer), TT_X(MFCreateAlignedMemoryBuffer), TT_X(MFCreateAsyncResult), TT_X(MFInvokeCallback),
    TT_X(MFPutWorkItem), TT_X(MFPutWorkItem2), TT_X(MFPutWorkItemEx), TT_X(MFAllocateWorkQueue), TT_X(MFAllocateWorkQueueEx), TT_X(MFAllocateSerialWorkQueue),
    TT_X(MFUnlockWorkQueue), TT_X(MFLockWorkQueue), TT_X(MFLockSharedWorkQueue), TT_X(MFJoinWorkQueue), TT_X(MFUnjoinWorkQueue),
    TT_X(MFBeginRegisterWorkQueueWithMMCSS), TT_X(MFBeginRegisterWorkQueueWithMMCSSEx), TT_X(MFEndRegisterWorkQueueWithMMCSS),
    TT_X(MFBeginUnregisterWorkQueueWithMMCSS), TT_X(MFEndUnregisterWorkQueueWithMMCSS),
    TT_X(MFGetWorkQueueMMCSSClass), TT_X(MFGetWorkQueueMMCSSPriority), TT_X(MFGetWorkQueueMMCSSTaskId),
    TT_X(MFRegisterPlatformWithMMCSS), TT_X(MFUnregisterPlatformFromMMCSS),
    TT_X(MFPutWorkItemEx2), TT_X(MFScheduleWorkItem), TT_X(MFScheduleWorkItemEx),
    TT_X(MFPutWaitingWorkItem), TT_X(MFCancelWorkItem), TT_X(MFAddPeriodicCallback), TT_X(MFRemovePeriodicCallback), TT_X(MFGetTimerPeriodicity),
    TT_X(MFCreatePathFromURL), TT_X(MFCreateMediaEvent), TT_X(MFCreateEventQueue),
    TT_X(MFInitMediaTypeFromWaveFormatEx), TT_X(MFCreateWaveFormatExFromMFMediaType), TT_X(MFTRegister), TT_X(MFTUnregister),
    TT_X(MFCreateLegacyMediaBufferOnMFMediaBuffer), TT_X(MFCreateMediaBufferWrapper),
    TT_X(MFSerializeAttributesToStream), TT_X(MFDeserializeAttributesFromStream), TT_X(MFCreateCollection),
    TT_X(CreatePropertyStore), TT_X(MFGetPluginControl), TT_X(MFCreateD3D12SynchronizationObject))
TT_EXPORTS("propsys", propsys_convert,
    TT_X(PropVariantToInt64), TT_X(PropVariantToUInt64), TT_X(PropVariantToInt32), TT_X(PropVariantToUInt32), TT_X(PropVariantToDouble),
    TT_X(PropVariantToBoolean))
