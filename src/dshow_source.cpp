/*
 * DirectShow sources: the File Source (Async) (CLSID_AsyncReader: IFileSourceFilter, an output pin with
 * IAsyncReader over a Win32 file handle) and Titania's FFmpeg splitter/decoder.
 *
 * The splitter's input pin takes any byte stream (MEDIATYPE_Stream) from a pin with IAsyncReader (the File
 * Source, or an application's own source reading from its archives) and opens it with libavformat through
 * that reader. Every audio and video stream FFmpeg can decode (uncompressed video also without FFmpeg's
 * rawvideo decoder) becomes an output pin ("Video", "Audio") that delivers uncompressed samples:
 * RGB32/RGB24/RGB565/RGB555 (bottom-up DIBs unless the type's biHeight is negative, like Windows'
 * decoders), YUY2/YV12/NV12/I420/IYUV video, 8/16-bit PCM or float audio. A demuxer thread queues packets
 * per stream; each connected pin has its own thread that decodes, converts into the downstream allocator's
 * buffers and delivers (so a renderer that blocks until a frame is due does not starve the other stream).
 * Seeking (IMediaSeeking on the output pins) flushes downstream, seeks the container and starts a new
 * segment: sample times are relative to the segment start and divided by the rate; frames before the target
 * are decoded but not delivered.
 */
#include "dshow.h"
#include "mf_ffmpeg.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/dib.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/locked_copy.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <deque>


#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace ds {
namespace {

/* ================================================================== File Source (Async) */

struct FilterPin {
    BaseFilter *f;
    tt::UnwindUndo undo;
    static void rel(void *p) { if (p && !tt_unwind_ending) static_cast<BaseFilter *>(p)->inner_release(); }
    __attribute__((always_inline)) explicit FilterPin(BaseFilter *x) : f(x), undo(nullptr, rel)
    {
        f->inner_addref();
        undo.held(f);
    }
    __attribute__((always_inline)) ~FilterPin()
    {
        undo.back();
        undo.end();
        f->inner_release();
    }
    FilterPin(const FilterPin &) = delete;
    FilterPin &operator=(const FilterPin &) = delete;
};

class AsyncReaderFilter;
class AsyncPin;
class AsyncReader final : public IAsyncReader_ {
public:
    AsyncPin *pin_;
    explicit AsyncReader(AsyncPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI RequestAllocator(IMemAllocator_ *preferred, ALLOCATOR_PROPERTIES *props, IMemAllocator_ **actual) override;
    HRESULT WINAPI Request(IMediaSample_ *sample, DWORD_PTR user) override;
    HRESULT WINAPI WaitForNext(DWORD timeout, IMediaSample_ **sample, DWORD_PTR *user) override;
    HRESULT WINAPI SyncReadAligned(IMediaSample_ *sample) override;
    HRESULT WINAPI SyncRead(LONGLONG pos, LONG len, BYTE *buf) override;
    HRESULT WINAPI Length(LONGLONG *total, LONGLONG *avail) override;
    HRESULT WINAPI BeginFlush() override;
    HRESULT WINAPI EndFlush() override;
};
class AsyncPin final : public OutputPin {
public:
    AsyncReader reader_{ this };
    AsyncPin(BaseFilter *f) : OutputPin(f, DSW("Output")) {}
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override;
    HRESULT on_connect(IPin_ *) override { return S_OK; }   /* pull model: no allocator here */
    HRESULT WINAPI Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt) override
    {
        AM_MEDIA_TYPE snap{};
        if (mt && !tt_peek_copy(&snap, mt, sizeof(snap))) return E_POINTER;
        if (mt && !(snap.majortype == GUID_NULL_) && snap.subtype == GUID_NULL_ && !(snap.formattype == GUID_NULL_)) {
            if (!receiver || !tt_probe_com_iface(receiver, 10, true)) return E_POINTER;
            FilterPin self_pin(filter_);
            {
                tt::UnwindLock l(filter_->lock_);
                if (peer_) return VFW_E_ALREADY_CONNECTED;
                if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
            }
            PIN_DIRECTION d;
            HRESULT qhr;
            { tt::AppCall app; qhr = receiver->QueryDirection(&d); }
            if (qhr >= 0 && d != PINDIR_INPUT) return VFW_E_INVALID_DIRECTION;
            /* Complete type (non-NULL major & format): try directly instead of wildcard enumeration (filesource.c:1387). */
            return try_connect(receiver, &snap);
        }
        return OutputPin::Connect(receiver, mt ? &snap : nullptr);
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IAsyncReader) return tt::com_publish(out, &reader_, this);
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOINTERFACE;
    }
};
class FileSource final : public IFileSourceFilter_ {
public:
    AsyncReaderFilter *f_;
    explicit FileSource(AsyncReaderFilter *f) : f_(f) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Load(const WCHAR *file, const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI GetCurFile(WCHAR **file, AM_MEDIA_TYPE *mt) override;
};
class AsyncReaderFilter final : public BaseFilter {
public:
    class AsyncEnumPins final : public tt::Com<AsyncEnumPins, IEnumPins_> {
        LONG own_refs_ = 1;
    public:
        AsyncReaderFilter *f_;
        std::vector<IPin_ *> snap_;
        size_t pos_ = 0;
        AsyncEnumPins(AsyncReaderFilter *f, std::vector<IPin_ *> snap, size_t pos)
            : f_(f), snap_(std::move(snap)), pos_(pos) { f_->AddRef(); }
        ~AsyncEnumPins() = default;
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<AsyncEnumPins *>(p);
            if (!self || tt_unwind_ending) return;
            if (AsyncReaderFilter *f = self->f_) {
                tt::UnwindUndo retry(self, destroy);
                self->f_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                f->Release();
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
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IEnumPins)
                return tt::com_publish(out, static_cast<IEnumPins_ *>(this), this);
            return E_NOINTERFACE;
        }
        HRESULT WINAPI TT_NOSP Next(ULONG n, IPin_ **out, ULONG *got) override
        {
            if (!out) return E_POINTER;
            if (n > 1 && !got) return E_INVALIDARG;
            if (n && ((size_t)n > SIZE_MAX / sizeof(*out) || !tt_mem_writable(out, (size_t)n * sizeof(*out))))
                return E_POINTER;
            if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
            IPin_ *const *pins = snap_.data();
            size_t total = snap_.size();
            size_t start_pos = pos_;
            ULONG k = 0;
            while (k < n && pos_ < total) {
                IPin_ *p = pins[pos_];
                p->AddRef();
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&out[k]), p)) {
                    p->Release();
                    while (k > 0) {
                        k--;
                        tt::com_poke_ptr_ms(reinterpret_cast<void **>(&out[k]), nullptr);
                        pins[start_pos + k]->Release();
                    }
                    pos_ = start_pos;
                    return E_POINTER;
                }
                pos_++;
                k++;
            }
            if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), k)) {
                while (k > 0) {
                    k--;
                    tt::com_poke_ptr_ms(reinterpret_cast<void **>(&out[k]), nullptr);
                    pins[start_pos + k]->Release();
                }
                pos_ = start_pos;
                return E_POINTER;
            }
            return k == n ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG n) override
        {
            if ((size_t)n > snap_.size() - pos_) return S_FALSE;
            pos_ += n;
            return S_OK;
        }
        HRESULT WINAPI Reset() override
        {
            tt::UnwindLock l(f_->lock_);
            if (!tt::try_vec_grow(snap_, f_->pins_.size())) return E_OUTOFMEMORY;
            snap_.assign(f_->pins_.begin(), f_->pins_.end());
            pos_ = 0;
            return S_OK;
        }
        HRESULT WINAPI Clone(IEnumPins_ **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            std::vector<IPin_ *> copy;
            if (!tt::try_vec_grow(copy, snap_.size())) return E_OUTOFMEMORY;
            copy.assign(snap_.begin(), snap_.end());
            IEnumPins_ *ep = new (std::nothrow) AsyncEnumPins(f_, std::move(copy), pos_);
            return tt::com_publish_owned(out, ep);
        }
    };
    AsyncPin *out_ = nullptr;
    FileSource fs_{ this };
    HANDLE file_ = nullptr;
    WCHAR *path_ = nullptr;
    AM_MEDIA_TYPE type_ = {};
    pthread_mutex_t io_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cond_ = PTHREAD_COND_INITIALIZER;
    std::vector<std::pair<IMediaSample_ *, DWORD_PTR>> done_;
    size_t done_head_ = 0;
    bool flushing_ = false;
    AsyncReaderFilter() : BaseFilter(CLSID_AsyncReader) {}
    static void drain_state(void *p)
    {
        auto *self = static_cast<AsyncReaderFilter *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->done_head_ < self->done_.size() || self->path_ || self->type_.pUnk || self->type_.pbFormat || self->file_) {
            tt::UnwindUndo retry(self, drain_state);
            while (self->done_head_ < self->done_.size()) {
                IMediaSample_ *smp = self->done_[self->done_head_++].first;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(smp);
            }
            self->done_.clear();
            self->done_head_ = 0;
            if (WCHAR *path = self->path_) {
                self->path_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_CoTaskMemFree(path);
            }
            AM_MEDIA_TYPE mt = self->type_;
            memset(&self->type_, 0, sizeof(self->type_));
            if (mt.pUnk || mt.pbFormat) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                mt_free(&mt);
            }
            if (HANDLE fh = std::exchange(self->file_, nullptr)) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (tt::Ref o = tt::handle(fh, 0)) tt_handle_close_if(fh, o.get());
            }
            retry.end();
        }
    }
    void destroy() override
    {
        drain_state(this);
    }
    ~AsyncReaderFilter()
    {
        if (file_) { if (tt::Ref o = tt::handle(file_, 0)) tt_handle_close_if(file_, o.get()); file_ = nullptr; }
        pthread_cond_destroy(&io_cond_);
        pthread_mutex_destroy(&io_lock_);
    }
    HRESULT WINAPI EnumPins(IEnumPins_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<IPin_ *> snap;
        {
            tt::UnwindLock l(lock_);
            if (!tt::try_vec_grow(snap, pins_.size())) return E_OUTOFMEMORY;
            snap.assign(pins_.begin(), pins_.end());
        }
        IEnumPins_ *ep = new (std::nothrow) AsyncEnumPins(this, std::move(snap), 0);
        return tt::com_publish_owned(out, ep);
    }
    LONGLONG file_size()
    {
        tt::SysvScopedLock l(io_lock_);
        if (!file_) return 0;
        LONGLONG n = 0;
        w32.GetFileSizeEx(file_, &n);
        return n;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IFileSourceFilter) return tt::com_publish(out, &fs_, this);
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOINTERFACE;
    }
    HRESULT read(LONGLONG pos, LONG len, BYTE *buf, LONG *got)
    {
        *got = 0;
        if (pos < 0 || len < 0) return E_INVALIDARG;
        if (len > 0 && (!buf || !tt_mem_writable(buf, (size_t)len))) return E_POINTER;
        tt::SysvScopedLock l(io_lock_);
        if (!file_) return E_UNEXPECTED;
        if (!w32.SetFilePointerEx(file_, pos, nullptr, 0 /* FILE_BEGIN */)) return E_FAIL;
        DWORD n = 0;
        if (!w32.ReadFile(file_, buf, (DWORD)len, &n, nullptr)) return E_FAIL;
        *got = (LONG)n;
        return n == (DWORD)len ? S_OK : S_FALSE;
    }
    HRESULT load(const WCHAR *file, const AM_MEDIA_TYPE *mt)
    {
        std::u16string file_snap;
        bool oom = false;
        if (!file || !tt_peek_guest_wstr(file, file_snap, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        const WCHAR *file_w = reinterpret_cast<const WCHAR *>(file_snap.c_str());
        AM_MEDIA_TYPE tmp_mt{};
        if (mt) {
            HRESULT mhr = mt_copy(&tmp_mt, mt);
            if (mhr < 0) return mhr;
        }
        WCHAR *dup_path = co_wcsdup(file_w);
        if (!dup_path) {
            mt_free(&tmp_mt);
            return E_OUTOFMEMORY;
        }
        bool already_loaded = false;
        {
            tt::UnwindLock l(lock_);
            already_loaded = (file_ != nullptr);
        }
        if (already_loaded) {
            tt_CoTaskMemFree(dup_path);
            mt_free(&tmp_mt);
            return E_UNEXPECTED;   /* loaded once */
        }
        std::u16string dec, raw;
        bool is_file = false;
        HANDLE h = INVALID_HANDLE_VALUE;
        if (tt_file_url_to_win_path(file_snap, &dec, &raw, &is_file)) {
            const std::u16string &first = is_file ? dec : raw;
            const std::u16string &second = is_file ? raw : dec;
            if (!first.empty())
                h = w32.CreateFileW(reinterpret_cast<const WCHAR *>(first.c_str()), 0x80000000 /* GENERIC_READ */, 1 | 2 | 4 /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */, nullptr,
                                    3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
            if ((h == INVALID_HANDLE_VALUE || !h) && !second.empty() && second != first)
                h = w32.CreateFileW(reinterpret_cast<const WCHAR *>(second.c_str()), 0x80000000, 1 | 2 | 4, nullptr,
                                    3, 0x80, nullptr);
        } else {
            h = w32.CreateFileW(file_w, 0x80000000 /* GENERIC_READ */, 1 | 2 | 4 /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */, nullptr,
                                3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        }
        if (h == INVALID_HANDLE_VALUE || !h) {
            DWORD e = w32.GetLastError();
            if (dup_path) tt_CoTaskMemFree(dup_path);
            mt_free(&tmp_mt);
            return (HRESULT)(0x80070000 | (e ? e : 2));
        }
        AM_MEDIA_TYPE detected{};
        if (!mt) {
            detected.majortype = MEDIATYPE_Stream;
            BYTE head[16] = {};
            DWORD nread = 0;
            w32.ReadFile(h, head, 16, &nread, nullptr);
            LONG got = (LONG)nread;
            static const BYTE asf[16] = { 0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c };
            static const GUID MEDIASUBTYPE_MPEG1Video_   = { 0xe436eb86, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID MEDIASUBTYPE_MPEG1Audio_   = { 0xe436eb87, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            static const GUID MEDIASUBTYPE_MPEG2_PROGRAM_ = { 0xe06d8022, 0xdb46, 0x11cf, { 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea } };
            if (got >= 12 && !memcmp(head, "RIFF", 4) && !memcmp(head + 8, "AVI ", 4)) detected.subtype = MEDIASUBTYPE_Avi;
            else if (got >= 12 && !memcmp(head, "RIFF", 4) && !memcmp(head + 8, "WAVE", 4)) detected.subtype = MEDIASUBTYPE_WAVE;
            else if (got >= 16 && !memcmp(head, asf, 16)) detected.subtype = MEDIASUBTYPE_Asf;
            else if (got >= 4 && head[0] == 0 && head[1] == 0 && head[2] == 1 && head[3] == 0xba)
                detected.subtype = (got >= 5 && (head[4] & 0xc0) == 0x40) ? MEDIASUBTYPE_MPEG2_PROGRAM_ : MEDIASUBTYPE_MPEG1System;
            else if (got >= 4 && head[0] == 0 && head[1] == 0 && head[2] == 1 && head[3] == 0xb3)
                detected.subtype = MEDIASUBTYPE_MPEG1Video_;
            else if (got >= 2 && head[0] == 0xff && (head[1] & 0xe0) == 0xe0)
                detected.subtype = MEDIASUBTYPE_MPEG1Audio_;
            detected.bFixedSizeSamples = TRUE;
            detected.lSampleSize = 1;
        }
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(lock_);
            if (file_) {
                hr = E_UNEXPECTED;
            } else {
                if (!out_) {
                    if (!tt::try_vec_grow(pins_, pins_.size() + 1u)) {
                        hr = E_OUTOFMEMORY;
                    } else {
                        out_ = new (std::nothrow) AsyncPin(this);
                        if (!out_) hr = E_OUTOFMEMORY;
                        else pins_.push_back(out_);
                    }
                }
                if (hr == S_OK) {
                    file_ = h;
                    h = INVALID_HANDLE_VALUE;
                    path_ = dup_path;
                    dup_path = nullptr;
                    memset(&type_, 0, sizeof type_);
                    if (mt) {
                        type_ = tmp_mt;
                        memset(&tmp_mt, 0, sizeof tmp_mt);
                    } else {
                        type_ = detected;
                    }
                }
            }
        }
        if (h != INVALID_HANDLE_VALUE) w32.CloseHandle(h);
        if (dup_path) tt_CoTaskMemFree(dup_path);
        mt_free(&tmp_mt);
        return hr;
    }
};

HRESULT AsyncPin::check_type(const AM_MEDIA_TYPE *mt)
{
    AM_MEDIA_TYPE snap{};
    if (!mt || !tt_peek_copy(&snap, mt, sizeof(snap))) return S_FALSE;
    AsyncReaderFilter *f = (AsyncReaderFilter *)filter_;
    if (snap.majortype != f->type_.majortype) return S_FALSE;
    if (!(f->type_.subtype == GUID_NULL_) && snap.subtype == GUID_NULL_) return S_FALSE;
    return S_OK;
}
HRESULT AsyncPin::get_type(int i, AM_MEDIA_TYPE *mt)
{
    AsyncReaderFilter *f = (AsyncReaderFilter *)filter_;
    if (!f->file_ || i > 1) return VFW_S_NO_MORE_ITEMS;
    if (i == 0) return mt_copy(mt, &f->type_);
    memset(mt, 0, sizeof *mt);   /* then the generic byte stream */
    mt->majortype = MEDIATYPE_Stream;
    mt->bFixedSizeSamples = TRUE; mt->lSampleSize = 1;
    return S_OK;
}
HRESULT AsyncReader::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG AsyncReader::AddRef() { return pin_->AddRef(); }
ULONG AsyncReader::Release() { return pin_->Release(); }
HRESULT AsyncReader::RequestAllocator(IMemAllocator_ *preferred, ALLOCATOR_PROPERTIES *props, IMemAllocator_ **actual)
{
    if (!props || !actual) return E_POINTER;
    if (!tt_mem_readable(props, sizeof(*props)) || !tt::com_clear(actual))
        return E_POINTER;
    ALLOCATOR_PROPERTIES req{}, got{};
    if (!tt_probe_peek_copy(&req, props, sizeof(req))) return E_POINTER;
    if (preferred && !tt_probe_com_iface(preferred, 4, true)) return E_INVALIDARG;
    if (req.cbAlign < 1) req.cbAlign = 1;
    if (preferred) {
        FilterPin self_pin(pin_->filter_);
        HRESULT phr;
        { tt::AppCall app; phr = preferred->SetProperties(&req, &got); }
        if (phr >= 0) {
            { tt::AppCall app; preferred->AddRef(); }
            return tt::com_publish_guest_owned(actual, preferred);
        }
    }
    IMemAllocator_ *a = nullptr;
    HRESULT hr = create_mem_allocator(&a);
    if (hr < 0) return hr;
    hr = a->SetProperties(&req, &got);
    if (hr < 0) { a->Release(); return hr; }
    return tt::com_publish_owned(actual, a);
}
static HRESULT sample_range(IMediaSample_ *s, LONGLONG *pos, LONG *len)
{
    REFERENCE_TIME st = 0, en = 0;
    HRESULT ghr;
    { tt::AppCall app; ghr = s->GetTime(&st, &en); }
    if (ghr < 0) return VFW_E_SAMPLE_TIME_NOT_SET_;
    if (st < 0) return E_INVALIDARG;
    if (en < st) return VFW_E_BUFFER_OVERFLOW;
    LONGLONG p = st / 10000000;
    LONGLONG l64 = (en - st) / 10000000;
    LONG sz = 0;
    { tt::AppCall app; sz = s->GetSize(); }
    if (sz < 0 || l64 > (LONGLONG)sz) return VFW_E_BUFFER_OVERFLOW;
    *pos = p;
    *len = (LONG)l64;
    return S_OK;
}
HRESULT AsyncReader::Request(IMediaSample_ *s, DWORD_PTR user)
{
    if (!s) return E_POINTER;
    if (!tt_probe_com_iface(s, 13, true)) return E_INVALIDARG;
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    FilterPin self_pin(f);
    LONGLONG pos; LONG len, got = 0;
    HRESULT hr = sample_range(s, &pos, &len);
    if (hr < 0) return hr;
    {
        tt::SysvScopedLock l(f->io_lock_);
        if (f->flushing_) return VFW_E_WRONG_STATE;
    }
    if (pos >= f->file_size()) return (HRESULT)0x80070026 /* HRESULT_FROM_WIN32(ERROR_HANDLE_EOF) */;
    BYTE *p = nullptr;
    { tt::AppCall app; hr = s->GetPointer(&p); }
    if (hr < 0 || (len && !p)) return hr < 0 ? hr : E_POINTER;
    hr = f->read(pos, len, p, &got);
    if (hr < 0) return hr;
    { tt::AppCall app; s->SetActualDataLength(got); s->AddRef(); }
    bool queued = false;
    {
        tt::SysvScopedLock l(f->io_lock_);
        if (f->done_head_ >= f->done_.size()) {
            f->done_.clear();
            f->done_head_ = 0;
        } else if (f->done_head_ > 64 && f->done_head_ * 2 >= f->done_.size()) {
            f->done_.erase(f->done_.begin(), f->done_.begin() + (ptrdiff_t)f->done_head_);
            f->done_head_ = 0;
        }
        if (tt::try_vec_grow(f->done_, f->done_.size() + 1)) {
            f->done_.push_back({ s, user });
            pthread_cond_broadcast(&f->io_cond_);
            queued = true;
        }
    }
    if (!queued) {
        tt::com_release_safe(s);
        return E_OUTOFMEMORY;
    }
    return S_OK;
}
HRESULT AsyncReader::WaitForNext(DWORD timeout, IMediaSample_ **s, DWORD_PTR *user)
{
    if (!s || !user || !tt_mem_writable(s, sizeof(*s)) || !tt_mem_writable(user, sizeof(*user)))
        return E_POINTER;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), nullptr) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(user), nullptr))
        return E_POINTER;
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    bool got = false;
    std::pair<IMediaSample_ *, DWORD_PTR> d{ nullptr, 0 };
    HRESULT hr = VFW_E_TIMEOUT;
    {
        tt::SysvScopedLock l(f->io_lock_);
        int64_t deadline_ns = -1;
        if (timeout != 0xFFFFFFFF) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + (int64_t)timeout * 1000000LL;
        }
        while (f->done_head_ >= f->done_.size() && !f->flushing_ && !tt_process_only_exiter()) {
            if (!tt_cond_wait_look(&f->io_cond_, &f->io_lock_, deadline_ns)) break;
        }
        got = f->done_head_ < f->done_.size();
        if (got) {
            d = f->done_[f->done_head_++];
            if (f->done_head_ >= f->done_.size()) {
                f->done_.clear();
                f->done_head_ = 0;
            }
        }
        hr = f->flushing_ ? VFW_E_WRONG_STATE : got ? S_OK : VFW_E_TIMEOUT;
    }
    if (got) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), d.first) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(user), reinterpret_cast<void *>(d.second))) {
            tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), nullptr);
            tt::com_release_safe(d.first);
            return E_POINTER;
        }
    }
    return hr;
}
HRESULT AsyncReader::SyncReadAligned(IMediaSample_ *s)
{
    if (!s) return E_POINTER;
    if (!tt_probe_com_iface(s, 13, true)) return E_INVALIDARG;
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    FilterPin self_pin(f);
    LONGLONG pos; LONG len, got = 0;
    HRESULT hr = sample_range(s, &pos, &len);
    if (hr < 0) return hr;
    if (pos >= f->file_size()) {
        { tt::AppCall app; s->SetActualDataLength(0); }
        return S_OK;
    }
    BYTE *p = nullptr;
    { tt::AppCall app; hr = s->GetPointer(&p); }
    if (hr < 0 || (len && !p)) return hr < 0 ? hr : E_POINTER;
    hr = f->read(pos, len, p, &got);
    if (hr >= 0) { tt::AppCall app; s->SetActualDataLength(got); }
    return hr;
}
HRESULT AsyncReader::SyncRead(LONGLONG pos, LONG len, BYTE *buf)
{
    if (!buf) return E_POINTER;
    LONG got;
    return ((AsyncReaderFilter *)pin_->filter_)->read(pos, len, buf, &got);
}
HRESULT AsyncReader::Length(LONGLONG *total, LONGLONG *avail)
{
    if (!total || !avail || !tt_mem_writable(total, sizeof(*total)) || !tt_mem_writable(avail, sizeof(*avail)))
        return E_POINTER;
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    LONGLONG n = 0;
    {
        tt::SysvScopedLock l(f->io_lock_);
        if (!f->file_) return E_UNEXPECTED;
        w32.GetFileSizeEx(f->file_, &n);
    }
    if (!tt_probe_poke_copy(total, &n, sizeof(n)) || !tt_probe_poke_copy(avail, &n, sizeof(n)))
        return E_POINTER;
    return S_OK;
}
HRESULT AsyncReader::BeginFlush()
{
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    tt::ScopedLock l(f->io_lock_);
    f->flushing_ = true;
    pthread_cond_broadcast(&f->io_cond_);
    return S_OK;
}
HRESULT AsyncReader::EndFlush()
{
    AsyncReaderFilter *f = (AsyncReaderFilter *)pin_->filter_;
    tt::ScopedLock l(f->io_lock_);
    f->flushing_ = false;
    return S_OK;
}
HRESULT FileSource::QueryInterface(const GUID &iid, void **out) { return f_->QueryInterface(iid, out); }
ULONG FileSource::AddRef() { return f_->AddRef(); }
ULONG FileSource::Release() { return f_->Release(); }
HRESULT FileSource::Load(const WCHAR *file, const AM_MEDIA_TYPE *mt) { return f_->load(file, mt); }
HRESULT FileSource::GetCurFile(WCHAR **file, AM_MEDIA_TYPE *mt)
{
    if (!file || !tt_mem_writable(file, sizeof(*file))) return E_POINTER;
    if (mt && !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
    if (!tt_poke_zero(file, sizeof(*file))) return E_POINTER;
    FilterPin self_pin(f_);
    WCHAR *dup = nullptr;
    AM_MEDIA_TYPE type_snap{};
    tt::IUnknown *unk = nullptr;
    bool has_path = false;
    bool oom = false;
    tt::UnwindUndo dup_undo(nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_CoTaskMemFree(p); });
    {
        std::u16string path_copy;
        std::vector<BYTE> fmt_bytes;
        {
            tt::UnwindLock l(f_->lock_);
            if (f_->path_) {
                has_path = true;
                size_t plen = tt_wcslen(f_->path_);
                if (!tt::try_str_reset_resize(path_copy, plen)) {
                    oom = true;
                } else {
                    if (plen) memcpy(&path_copy[0], f_->path_, plen * sizeof(WCHAR));
                    if (mt) {
                        type_snap = f_->type_;
                        unk = f_->type_.pUnk;
                        type_snap.pUnk = nullptr;
                        type_snap.pbFormat = nullptr;
                        if (f_->type_.cbFormat && f_->type_.pbFormat) {
                            if (!tt::try_vec_grow(fmt_bytes, f_->type_.cbFormat))
                                oom = true;
                            else
                                fmt_bytes.assign(f_->type_.pbFormat, f_->type_.pbFormat + f_->type_.cbFormat);
                        } else {
                            type_snap.cbFormat = 0;
                        }
                    }
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!has_path) {
            if (mt) {
                AM_MEDIA_TYPE zero_mt{};
                if (!tt_probe_poke_copy(mt, &zero_mt, sizeof(zero_mt))) return E_POINTER;
            }
            return S_OK;
        }
        dup = co_wcsdup((const WCHAR *)path_copy.c_str());
        if (!dup) return E_OUTOFMEMORY;
        dup_undo.held(dup);
        if (mt && !fmt_bytes.empty()) {
            type_snap.pbFormat = (BYTE *)tt_CoTaskMemAlloc(fmt_bytes.size());
            if (!type_snap.pbFormat) {
                dup_undo.end();
                tt_CoTaskMemFree(dup);
                return E_OUTOFMEMORY;
            }
            memcpy(type_snap.pbFormat, fmt_bytes.data(), fmt_bytes.size());
        }
    }
    tt::UnwindUndo fmt_undo(type_snap.pbFormat, [](void *p) { if (p && !tt_unwind_ending) tt_CoTaskMemFree(p); });
    tt::UnwindUndo unk_undo(nullptr, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (mt && unk && tt::com_addref_safe(unk)) {
        type_snap.pUnk = unk;
        unk_undo.held(unk);
    }
    auto cleanup = [&]() {
        if (type_snap.pbFormat) {
            BYTE *pb = type_snap.pbFormat;
            type_snap.pbFormat = nullptr;
            fmt_undo.end();
            tt_CoTaskMemFree(pb);
        } else {
            fmt_undo.end();
        }
        dup_undo.end();
        tt_CoTaskMemFree(dup);
        if (type_snap.pUnk) {
            tt::IUnknown *u = type_snap.pUnk;
            type_snap.pUnk = nullptr;
            unk_undo.end();
            tt::com_release_safe(u);
        } else {
            unk_undo.end();
        }
    };
    if (mt && !tt_probe_poke_copy(mt, &type_snap, sizeof(type_snap))) {
        cleanup();
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(file), dup)) {
        if (mt) {
            tt_poke_zero(mt, sizeof(*mt));
        }
        cleanup();
        return E_POINTER;
    }
    unk_undo.end();
    fmt_undo.end();
    dup_undo.end();
    return S_OK;
}

} // namespace

static HRESULT create_async_reader_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    return tt::finish_agg(new (std::nothrow) AsyncReaderFilter(), outer, g, out);
}
HRESULT create_async_reader(const GUID &iid, void **out)
{
    return create_async_reader_agg(nullptr, iid, out);
}
HRESULT async_reader_load(IBaseFilter_ *f, const WCHAR *file)
{
    if (!f || !tt_probe_com_iface(f, 3, true)) return E_INVALIDARG;
    IFileSourceFilter_ *fs = nullptr;
    HRESULT hr;
    GUID iid_fs = IID_IFileSourceFilter;
    asm volatile("" : "+m"(iid_fs));
    { tt::AppCall app; hr = f->QueryInterface(iid_fs, (void **)&fs); }
    if (hr < 0 || !fs) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(fs, 4, true)) { tt::com_release_safe(fs); return E_INVALIDARG; }
    tt::CallRefs refs;
    refs.hold(fs, [](void *p) { tt::com_release_safe(static_cast<IFileSourceFilter_ *>(p)); });
    { tt::AppCall app; hr = fs->Load(file, nullptr); }
    return hr;
}

/* ================================================================== the FFmpeg splitter */

#ifdef TT_HAVE_FFMPEG
namespace {

struct OutFormat { const GUID *sub; AVPixelFormat pix; int bpp; DWORD compression; bool rgb; };
const OutFormat video_formats[] = {
    { &MEDIASUBTYPE_RGB32, AV_PIX_FMT_BGR0, 32, 0, true },
    { &MEDIASUBTYPE_RGB24, AV_PIX_FMT_BGR24, 24, 0, true },
    { &MEDIASUBTYPE_RGB565, AV_PIX_FMT_RGB565LE, 16, 3 /* BI_BITFIELDS */, true },
    { &MEDIASUBTYPE_RGB555, AV_PIX_FMT_RGB555LE, 16, 0, true },
    { &MEDIASUBTYPE_YUY2, AV_PIX_FMT_YUYV422, 16, 0x32595559, false },
    { &MEDIASUBTYPE_YV12, AV_PIX_FMT_YUV420P, 12, 0x32315659, false },
    { &MEDIASUBTYPE_NV12, AV_PIX_FMT_NV12, 12, 0x3231564E, false },
    { &MEDIASUBTYPE_I420, AV_PIX_FMT_YUV420P, 12, 0x30323449, false },
    { &MEDIASUBTYPE_IYUV, AV_PIX_FMT_YUV420P, 12, 0x56555949, false },
    { &MEDIASUBTYPE_ARGB32, AV_PIX_FMT_BGRA, 32, 0, true },
};
const OutFormat *video_format(const GUID &sub) { for (auto &f : video_formats) if (*f.sub == sub) return &f; return nullptr; }
/* the luma (or packed) stride of a frame w pixels wide; NV12's interleaved chroma rows need an even one */
LONG plane_stride(const OutFormat *f, LONG w)
{
    if (!f || w <= 0) return 0;
    uint64_t wu = (uint64_t)(uint32_t)w, s = 0;
    if (f->rgb) {
        if (!tt_dib_stride(wu, (uint32_t)f->bpp, &s) || s > (uint64_t)INT32_MAX) return 0;
        return (LONG)s;
    }
    if (f->bpp == 16) {
        s = wu * 2u;
        return s <= (uint64_t)INT32_MAX ? (LONG)s : 0;
    }
    if (f->pix == AV_PIX_FMT_NV12) {
        s = (wu + 1u) & ~1ull;
        return s <= (uint64_t)INT32_MAX ? (LONG)s : 0;
    }
    return w;
}
/* 4:2:0 chroma planes are rounded up: (w + 1) / 2 x (h + 1) / 2 (bug: w / 2 x h / 2, so sws_scale wrote
 * past the sample at odd sizes) */
LONG image_size(const OutFormat *f, LONG w, LONG h)
{
    if (!f || w <= 0 || h <= 0) return 0;
    LONG s = plane_stride(f, w);
    if (s <= 0) return 0;
    uint64_t su = (uint64_t)(uint32_t)s, hu = (uint64_t)(uint32_t)h, total = 0;
    if (f->rgb || f->bpp == 16) {
        return tt_dib_bytes(su, hu, &total, (uint64_t)INT32_MAX) ? (LONG)total : 0;
    }
    if (f->pix == AV_PIX_FMT_NV12) {
        uint64_t luma = 0, chroma = 0;
        if (!tt_dib_bytes(su, hu, &luma, (uint64_t)INT32_MAX) ||
            !tt_dib_bytes(su, (hu + 1u) / 2u, &chroma, (uint64_t)INT32_MAX) ||
            !tt::checked_add(luma, chroma, &total) || total > (uint64_t)INT32_MAX)
            return 0;
        return (LONG)total;
    }
    uint64_t luma = 0, cplane = 0, chroma = 0;
    if (!tt_dib_bytes(su, hu, &luma, (uint64_t)INT32_MAX) ||
        !tt_dib_bytes((su + 1u) / 2u, (hu + 1u) / 2u, &cplane, (uint64_t)INT32_MAX) ||
        !tt::checked_mul(cplane, 2u, &chroma) ||
        !tt::checked_add(luma, chroma, &total) || total > (uint64_t)INT32_MAX)
        return 0;
    return (LONG)total;
}

class Splitter;
class SplitOut;
class SplitSeeking final : public IMediaSeeking_ {
public:
    Splitter *s_;
    explicit SplitSeeking(Splitter *s) : s_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI TT_NOSP GetCapabilities(DWORD *c) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), 0x3Fu) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP CheckCapabilities(DWORD *c) override
    {
        DWORD want = 0;
        if (!c || !tt_peek_copy(&want, c, sizeof(want))) return E_POINTER;
        DWORD matched = want & 0x3Fu;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), matched)) return E_POINTER;
        return !matched ? E_FAIL : matched == want ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP IsFormatSupported(const GUID *f) override
    {
        GUID g{};
        if (!tt_probe_read_guid(f, &g)) return E_POINTER;
        return g == TIME_FORMAT_MEDIA_TIME ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP QueryPreferredFormat(GUID *f) override
    {
        return (f && tt_poke_copy(f, &TIME_FORMAT_MEDIA_TIME, sizeof(*f))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetTimeFormat(GUID *f) override
    {
        return (f && tt_poke_copy(f, &TIME_FORMAT_MEDIA_TIME, sizeof(*f))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP IsUsingTimeFormat(const GUID *f) override
    {
        GUID g{};
        if (!tt_probe_read_guid(f, &g)) return E_POINTER;
        return g == TIME_FORMAT_MEDIA_TIME ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP SetTimeFormat(const GUID *f) override
    {
        GUID g{};
        if (!tt_probe_read_guid(f, &g)) return E_POINTER;
        return g == TIME_FORMAT_MEDIA_TIME ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetDuration(LONGLONG *d) override;
    HRESULT WINAPI TT_NOSP GetStopPosition(LONGLONG *s) override;
    HRESULT WINAPI TT_NOSP GetCurrentPosition(LONGLONG *c) override;
    HRESULT WINAPI TT_NOSP ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        GUID gtf{}, gsf{};
        if ((tf && !tt_probe_read_guid(tf, &gtf)) || (sf && !tt_probe_read_guid(sf, &gsf))) return E_POINTER;
        if ((tf && !(gtf == TIME_FORMAT_MEDIA_TIME)) || (sf && !(gsf == TIME_FORMAT_MEDIA_TIME))) return E_INVALIDARG;
        return tt_poke_copy(t, &src, sizeof(src)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf) override;
    HRESULT WINAPI TT_NOSP GetPositions(LONGLONG *cur, LONGLONG *stop) override;
    HRESULT WINAPI TT_NOSP GetAvailable(LONGLONG *e, LONGLONG *l) override;
    HRESULT WINAPI SetRate(double r) override;
    HRESULT WINAPI TT_NOSP GetRate(double *r) override;
    HRESULT WINAPI TT_NOSP GetPreroll(LONGLONG *p) override
    {
        return (p && tt_poke_zero(p, sizeof(*p))) ? S_OK : E_POINTER;
    }
};

class SplitIn final : public InputPin {
public:
    explicit SplitIn(BaseFilter *f) : InputPin(f, DSW("Input")) {}
    bool uses_memory() override { return false; }   /* pull: IAsyncReader upstream */
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        GUID maj{};
        if (!mt || !tt_peek_copy(&maj, &mt->majortype, sizeof(maj))) return S_FALSE;
        return maj == MEDIATYPE_Stream ? S_OK : S_FALSE;
    }
    HRESULT on_connect(IPin_ *peer) override;
    void on_disconnect() override;
};

class SplitOut final : public OutputPin {
public:
    Splitter *s_;
    int index_;
    AVStream *st_;
    bool video_;
    AVCodecContext *dec_ = nullptr;
    bool raw_ = false;                               /* uncompressed: frames over the packets, no decoder */
    bool palette_due_ = false;                       /* the next packet takes the colours of an 8-bit video along */
    AVFrame *frame_ = nullptr;                       /* persistent reusable decode frame */
    std::deque<AVPacket *> q_;
    bool eof_ = false;
    HANDLE thread_ = nullptr;
    bool discont_ = true;
    /* the output format */
    const OutFormat *of_ = nullptr; LONG ow_ = 0, oh_ = 0, ostride_ = 0, osize_ = 0; bool bottom_up_ = false;
    LONG off_x_ = 0, off_y_ = 0, dst_w_ = 0, dst_h_ = 0;
    SwsContext *sws_ = nullptr; int sws_w_ = 0, sws_h_ = 0, sws_f_ = -1;
    SwrContext *swr_ = nullptr; int swr_rate_ = 0, swr_fmt_ = -1, swr_ch_ = 0, swr_order_ = 0; uint64_t swr_mask_ = 0;
    AVSampleFormat ofmt_ = AV_SAMPLE_FMT_S16; int orate_ = 0, och_ = 0, oblock_ = 0;
    uint8_t *audio_tmp_ = nullptr; size_t audio_tmp_cap_ = 0;
    LONGLONG next_audio_ = -1;
    SplitOut(Splitter *s, int index, AVStream *st, const WCHAR *name);
    ~SplitOut() { reset(); }
    void reset()
    {
        if (dec_) av.avcodec_free_context(&dec_);
        raw_ = false;
        if (frame_) av.av_frame_free(&frame_);
        if (sws_) { av.sws_freeContext(sws_); sws_ = nullptr; }
        if (swr_) av.swr_free(&swr_);
        swr_rate_ = 0; swr_fmt_ = -1; swr_ch_ = 0; swr_order_ = 0; swr_mask_ = 0;
        free(audio_tmp_); audio_tmp_ = nullptr; audio_tmp_cap_ = 0;
        for (auto *p : q_) av.av_packet_free(&p);
        q_.clear();
        if (cur_pkt_) av.av_packet_free(&cur_pkt_);
        st_ = nullptr;   /* the format context goes: a pin the application still holds offers nothing */
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override;
    void buffer_props(ALLOCATOR_PROPERTIES *p) override;
    HRESULT query_extra(const GUID &iid, void **out) override;
    HRESULT on_connect(IPin_ *peer) override;
    bool open_decoder();
    void add_palette(AVPacket *pkt);
    AVPacket *cur_pkt_ = nullptr;
    static void thread_undo(void *arg);
    static void thread(void *p);
    int process(AVFrame *f);   /* 0 ok, 1 delivery stopped, 2 past the stop position */
    int deliver_video(AVFrame *f, LONGLONG t, LONGLONG dur);
    int deliver_audio(AVFrame *f, LONGLONG t);
};

struct SplitterIo {
    IAsyncReader_ *reader = nullptr;
    LONGLONG pos = 0;
    LONGLONG len = 0;
};
struct RetiredAv {
    SplitterIo io_st{};
    AVFormatContext *fmt = nullptr;
    AVIOContext *io = nullptr;
    RetiredAv *next = nullptr;
};
static RetiredAv *g_retired_av = nullptr;
static void dshow_av_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_dshow_av_drain_hook, dshow_av_drain_retired)
static void dshow_av_push_list(void *p)
{
    auto *list = static_cast<RetiredAv *>(p);
    if (!list) return;
    RetiredAv *tail = list;
    while (tail->next) tail = tail->next;
    RetiredAv *h = __atomic_load_n(&g_retired_av, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_retired_av, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dshow_av_drain_hook);
}
static void dshow_av_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_av, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dshow_av_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, dshow_av_push_list, /*at_end=*/true);
    RetiredAv *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_av, (RetiredAv *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RetiredAv *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
        }
        tt_av_close(&cur->fmt, &cur->io);
        delete cur;
    }
    repush.end();
}

class Splitter final : public BaseFilter {
public:
    SplitIn *in_;
    SplitSeeking seeking_{ this };
    std::vector<SplitOut *> outs_, dead_;
    SplitterIo io_st_{};
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
    LONGLONG t0_ = 0;                       /* the container's start time (100 ns) */
    LONGLONG duration_ = 0;
    /* streaming */
    tt::CallMutex state_lock_;
    pthread_mutex_t q_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t q_cond_ = PTHREAD_COND_INITIALIZER;
    bool quit_ = false, streaming_ = false, stopping_ = false, stop_pending_ = false;
    uint32_t stop_gen_ = 0;
    HANDLE demux_ = nullptr;
    AVPacket *demux_pkt_ = nullptr;
    std::vector<SplitOut *> streams_;       /* the pins being streamed (connected, decoder open) */
    LONGLONG start_ = 0, stop_ = 0;         /* media times of the segment */
    double rate_ = 1.0;
    LONGLONG position_ = 0;                 /* media time of the last delivered sample */
    LONG delivered_ = 0;                    /* samples delivered since the segment started */
    bool has_video_ = false;                /* a connected video pin sets the position */
    Splitter() : BaseFilter(CLSID_TtFFmpegSplitter), in_(new (std::nothrow) SplitIn(this))
    {
        if (in_) pins_.push_back(in_);
    }
    ~Splitter()
    {
        for (auto *p : dead_) delete p;
        if (demux_pkt_) av.av_packet_free(&demux_pkt_);
        tt_av_close(&fmt_, &io_);
        pthread_cond_destroy(&q_cond_);
        pthread_mutex_destroy(&q_lock_);
    }
    void destroy() override
    {
        stop_streaming();
        close();
    }
    void close()
    {
        if (demux_pkt_) av.av_packet_free(&demux_pkt_);
        tt_av_close(&fmt_, &io_);
        if (IAsyncReader_ *r = io_st_.reader) {
            io_st_.reader = nullptr;
            tt::com_release_safe(r);
        }
    }
    static void open_unwind_end(void *p)
    {
        auto *r = static_cast<RetiredAv *>(p);
        if (!r || !tt_unwind_ending) return;
        if (r->io) r->io->opaque = nullptr;
        dshow_av_push_list(r);
    }
    static void open_unwind_seh(void *p)
    {
        auto *r = static_cast<RetiredAv *>(p);
        if (!r || tt_unwind_ending) return;
        tt_av_close(&r->fmt, &r->io);
        delete r;
    }
    static int io_read(void *opaque, uint8_t *buf, int n)
    {
        SplitterIo *s = (SplitterIo *)opaque;
        if (!s || !s->reader || !tt_probe_com_slots(s->reader, { 7 })) return AVERROR(EIO);
        if (n <= 0) return 0;
        if (s->pos >= s->len) return AVERROR_EOF;
        LONG len = (LONG)(s->len - s->pos < n ? s->len - s->pos : n);
        /* Stage in <2 GiB guest heap so non-LAA i386 guest SyncRead never sees host av_malloc memory. */
        BYTE *gbuf = static_cast<BYTE *>(tt_heap_alloc((size_t)len, false));
        if (!gbuf) return AVERROR(ENOMEM);
        tt::UnwindUndo gbuf_undo(gbuf, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = s->reader->SyncRead(s->pos, len, gbuf); }
        if (hr == S_OK) memcpy(buf, gbuf, (size_t)len);
        gbuf_undo.end();
        tt_heap_free(gbuf);
        if (hr < 0) return AVERROR(EIO);
        if (hr != S_OK) return AVERROR_EOF;   /* short: the file shrank, the buffer holds no valid count */
        s->pos += len;
        return len;
    }
    static int64_t io_seek(void *opaque, int64_t off, int whence)
    {
        SplitterIo *s = (SplitterIo *)opaque;
        if (!s) return -1;
        if (whence & AVSEEK_SIZE) return s->len;
        whence &= ~AVSEEK_FORCE;
        if (whence == SEEK_CUR) off += s->pos;
        else if (whence == SEEK_END) off += s->len;
        if (off < 0) return -1;
        s->pos = off;
        return off;
    }
    /* Called off lock_ from SplitIn::on_connect; relocks only to verify peer/state and publish. */
    HRESULT open(IAsyncReader_ *r, IPin_ *peer, tt::CallMutexTempUnlock &unl, tt::CallRefs &refs)
    {
        if (!r || !tt_probe_com_slots(r, { 7, 8 })) return VFW_E_TYPE_NOT_ACCEPTED;
        if (!tt_av_load()) return VFW_E_TYPE_NOT_ACCEPTED;
        HRESULT lhr = E_FAIL;
        LONGLONG total_len = -1;
        {
            struct LenPair { LONGLONG total, avail; };
            tt::GuestScratch<LenPair> lp;
            if (!lp) return E_OUTOFMEMORY;
            tt::UnwindUndo lp_undo(lp.heap ? (void *)lp.get() : nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
            { tt::AppCall app; lhr = r->Length(&lp->total, &lp->avail); }
            total_len = lp->total;
            lp_undo.end();
        }
        if (lhr < 0 || total_len < 0) return VFW_E_TYPE_NOT_ACCEPTED;
        dshow_av_drain_retired();
        RetiredAv *rav = new (std::nothrow) RetiredAv();
        if (!rav) return E_OUTOFMEMORY;
        rav->io_st.reader = r;
        rav->io_st.pos = 0;
        rav->io_st.len = total_len;
        rav->fmt = av.avformat_alloc_context();
        unsigned char *buf = rav->fmt ? (unsigned char *)av.av_malloc(65536) : nullptr;
        rav->io = buf ? av.avio_alloc_context(buf, 65536, 0, &rav->io_st, io_read, nullptr, io_seek) : nullptr;
        if (!rav->io) {
            if (buf) av.av_free(buf);
            if (rav->fmt) av.avformat_free_context(rav->fmt);
            delete rav;
            return E_OUTOFMEMORY;
        }
        rav->fmt->pb = rav->io;
        rav->fmt->flags |= AVFMT_FLAG_CUSTOM_IO;
        tt::UnwindUndo open_undo_seh(rav, open_unwind_seh, /*at_end=*/false);
        tt::UnwindUndo open_undo_end(rav, open_unwind_end, /*at_end=*/true);
        if (av.avformat_open_input(&rav->fmt, nullptr, nullptr, nullptr) < 0) {
            open_undo_end.end(); open_undo_seh.end();
            rav->fmt = nullptr;
            tt_av_close(&rav->fmt, &rav->io);
            delete rav;
            return VFW_E_UNSUPPORTED_STREAM;
        }
        if (av.avformat_find_stream_info(rav->fmt, nullptr) < 0) {
            open_undo_end.end(); open_undo_seh.end();
            tt_av_close(&rav->fmt, &rav->io);
            delete rav;
            return VFW_E_UNSUPPORTED_STREAM;
        }
        open_undo_end.end();
        open_undo_seh.end();
        LONGLONG st_t0 = rav->fmt->start_time != AV_NOPTS_VALUE ? rav->fmt->start_time * 10 : 0;
        LONGLONG st_dur = rav->fmt->duration != AV_NOPTS_VALUE ? rav->fmt->duration * 10 : 0;
        std::vector<SplitOut *> staged_outs;
        auto cleanup_staged = [&]() {
            for (auto *x : staged_outs) { x->reset(); delete x; }
            staged_outs.clear();
            tt_av_close(&rav->fmt, &rav->io);
            delete rav;
        };
        int nv = 0, na = 0;
        for (unsigned i = 0; i < rav->fmt->nb_streams; i++) {
            AVStream *st = rav->fmt->streams[i];
            AVCodecParameters *cp = st->codecpar;
            if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
            bool v = cp->codec_type == AVMEDIA_TYPE_VIDEO, a = cp->codec_type == AVMEDIA_TYPE_AUDIO;
            if ((!v && !a) || (!av.avcodec_find_decoder(cp->codec_id) && tt_av_raw_format(cp) == AV_PIX_FMT_NONE)) continue;
            if (v && (cp->width <= 0 || cp->height <= 0)) continue;
            if (a && (cp->sample_rate <= 0 || cp->ch_layout.nb_channels <= 0)) continue;
            WCHAR name[16];
            const char *base = v ? "Video" : "Audio";
            int k = v ? nv++ : na++;
            int j = 0;
            for (; base[j]; j++) name[j] = (WCHAR)base[j];
            if (k) { name[j++] = ' '; name[j++] = (WCHAR)('0' + (k + 1) % 10); }
            name[j] = 0;
            constexpr size_t so_probe = sizeof(SplitOut) + 512u + 32u * sizeof(void *);
            SplitOut *o = tt::try_alloc_probe(so_probe) ? new (std::nothrow) SplitOut(this, (int)i, st, name) : nullptr;
            if (!o || !tt::try_vec_grow(staged_outs, staged_outs.size() + 1u)) {
                delete o;
                cleanup_staged();
                return E_OUTOFMEMORY;
            }
            staged_outs.push_back(o);
        }
        if (staged_outs.empty()) { cleanup_staged(); return VFW_E_UNSUPPORTED_STREAM; }
        AVPacket *old_pkt = nullptr;
        AVFormatContext *old_fmt = nullptr;
        AVIOContext *old_io = nullptr;
        IAsyncReader_ *old_reader = nullptr;
        HRESULT pub_hr = S_OK;
        unl.relock();
        if (in_->peer_ != peer || state_ != State_Stopped) {
            pub_hr = VFW_E_NOT_CONNECTED;
        } else if (!tt::try_vec_grow(outs_, outs_.size() + staged_outs.size()) ||
                   !tt::try_vec_grow(pins_, pins_.size() + staged_outs.size())) {
            pub_hr = E_OUTOFMEMORY;
        } else {
            old_pkt = demux_pkt_; demux_pkt_ = nullptr;
            old_fmt = fmt_; fmt_ = rav->fmt; rav->fmt = nullptr;
            old_io = io_; io_ = rav->io; rav->io = nullptr;
            old_reader = io_st_.reader;
            io_st_ = rav->io_st;
            io_->opaque = &io_st_;
            t0_ = st_t0;
            duration_ = st_dur;
            stop_ = st_dur;
            for (auto *o : staged_outs) {
                outs_.push_back(o);
                pins_.push_back(o);
            }
            staged_outs.clear();
        }
        unl.unlock(&lock_);
        if (pub_hr < 0) {
            cleanup_staged();
            return pub_hr;
        }
        refs.give(r);
        delete rav;
        if (old_pkt) av.av_packet_free(&old_pkt);
        tt_av_close(&old_fmt, &old_io);
        std::vector<SplitOut *>().swap(staged_outs);
        if (old_reader) tt::com_release_safe(old_reader);
        return S_OK;
    }
    /* on_disconnect (lock_ held): refs/box made and dropped, and the peers disconnected, off lock_ */
    void remove_outputs()
    {
        tt::CallMutexTempUnlock unl;
        unl.unlock(&lock_);
        {
            tt::BoxVec<SplitOut *> detached;
            tt::CallRefs refs;
            unl.relock();
            bool ok = detached.v && tt::try_vec_grow(*detached.v, outs_.size());
            if (ok) detached.v->assign(outs_.begin(), outs_.end());
            for (auto *o : outs_)
                if (tt::try_vec_grow(dead_, dead_.size() + 1u)) dead_.push_back(o);   /* the application may still hold the pin */
            outs_.clear();
            streams_.clear();
            stop_gen_++;
            pins_.resize(1);
            IAsyncReader_ *old_r = io_st_.reader;
            io_st_.reader = nullptr;
            AVPacket *old_pkt = demux_pkt_; demux_pkt_ = nullptr;
            AVFormatContext *old_fmt = fmt_; fmt_ = nullptr;
            AVIOContext *old_io = io_; io_ = nullptr;
            unl.unlock(&lock_);
            if (old_r) refs.hold(old_r, [](void *p) { tt::com_release_safe((IAsyncReader_ *)p); });
            if (old_pkt) av.av_packet_free(&old_pkt);
            tt_av_close(&old_fmt, &old_io);
            if (ok) {
                for (auto *o : *detached.v) {
                    IPin_ *peer = nullptr;
                    if (o->ConnectedTo(&peer) >= 0 && peer) {
                        refs.hold(peer, [](void *p) { tt::com_release_safe((IPin_ *)p); });
                        bool pok = tt_probe_com_slots(peer, { 5 });
                        o->Disconnect();
                        if (pok) { tt::AppCall app; peer->Disconnect(); }
                        refs.undo(peer);
                    }
                    o->reset();
                }
            }
        }
        unl.relock();
    }
    std::vector<SplitOut *> active()
    {
        std::vector<SplitOut *> v;
        if (!tt::try_vec_grow(v, outs_.size())) return v;
        for (auto *o : outs_) if (o->peer_) v.push_back(o);
        return v;
    }
    LONGLONG media_time(int64_t pts, AVRational tb) { return tt_av_to_100ns(pts, tb) - t0_; }
    static void demux_undo(void *arg)
    {
        Splitter *s = static_cast<Splitter *>(arg);
        if (!s) return;
        tt::PlainLock l(s->q_lock_);
        for (auto *o : s->streams_) o->eof_ = true;
        pthread_cond_broadcast(&s->q_cond_);
    }
    template <class D>
    static inline bool dshow_src_deque_can_push(const D &d, size_t add = 1u) noexcept
    {
        using T = typename D::value_type;
        if (!add) return true;
        const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
        const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
        const size_t new_chunks = (add - 1u) / per_chunk + 1u;
        size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0, need = 0;
        if (!tt::checked_add(d.size() / per_chunk, new_chunks + 1u, &chunks) ||
            !tt::checked_add(chunks, (size_t)8u, &map_slots) ||
            !tt::checked_mul(new_chunks, chunk_bytes, &chunk_total) ||
            !tt::checked_mul(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
            !tt::checked_add(chunk_total, map_bytes, &need))
            return false;
        return tt::try_alloc_probe(need);
    }
    static void demux(void *p)
    {
        Splitter *s = (Splitter *)p;
        tt::UnwindUndo undo(s, demux_undo, /*at_end=*/true);
        const auto &act = s->streams_;
        for (;;) {
            bool done = false;
            {
                tt::SysvScopedLock ql(s->q_lock_);
                bool any_open = false;
                for (;;) {
                    if (s->quit_ || tt_process_only_exiter()) break;
                    size_t total = 0;
                    bool starving = false;
                    any_open = false;
                    for (auto *o : act) {
                        if (!o->eof_) {
                            total += o->q_.size();
                            any_open = true;
                            if (o->q_.empty()) starving = true;
                        }
                    }
                    if (!any_open) break;
                    if ((!starving && total >= 64) || total >= 4096)
                        tt_cond_wait_look(&s->q_cond_, &s->q_lock_);
                    else break;
                }
                done = s->quit_ || !any_open || tt_process_only_exiter();
            }
            if (done) break;
            AVPacket *pkt = av.av_packet_alloc();
            {
                tt::SysvScopedLock ql(s->q_lock_);
                s->demux_pkt_ = pkt;
            }
            int r = pkt ? av.av_read_frame(s->fmt_, pkt) : AVERROR(ENOMEM);   /* out of memory ends the stream */
            bool stop = false;
            {
                tt::SysvScopedLock ql(s->q_lock_);
                s->demux_pkt_ = nullptr;
                if (r < 0) {
                    for (auto *o : act) o->eof_ = true;
                    pthread_cond_broadcast(&s->q_cond_);
                    stop = true;
                } else {
                    SplitOut *dst = nullptr;
                    for (auto *o : act) if (o->index_ == pkt->stream_index && !o->eof_) dst = o;
                    if (dst) {
                        if (dshow_src_deque_can_push(dst->q_)) {
                            dst->q_.push_back(pkt);
                            pkt = nullptr;
                            pthread_cond_broadcast(&s->q_cond_);
                        } else {
                            for (auto *o : act) o->eof_ = true;
                            pthread_cond_broadcast(&s->q_cond_);
                            stop = true;
                        }
                    }
                }
            }
            if (pkt) av.av_packet_free(&pkt);
            if (stop) break;
        }
        undo.end();
    }
    void snap_allocs(tt::CallRefs &refs, std::vector<IMemAllocator_ *> &out,
                     std::vector<SplitOut *> &outs, tt::UnwindUndo &weak_u)
    {
        outs.clear();
        {
            tt::UnwindLock l(lock_);
            if (!outs_.empty() && tt::try_vec_grow(outs, outs_.size()))
                outs.assign(outs_.begin(), outs_.end());
        }
        for (auto *o : outs) {
            IMemAllocator_ *a = nullptr;
            ds::WeakStripe *st = nullptr;
            {
                tt::UnwindLock l(lock_);
                a = o->alloc_;
                if (a) st = ds::weak_pin_enter(&o->alloc_, weak_u);
            }
            if (a && st) {
                { tt::AppCall app; a->AddRef(); }
                ds::weak_pin_leave(st, weak_u);
                refs.hold(a);
                out.push_back(a);
            }
        }
    }
    /* starts delivering from start_ (state_lock_ held; lock_ dropped across downstream NewSegment; caller hoists refs/boxes/stop_u) */
    HRESULT start_streaming(uint32_t gen, tt::CallRefs &refs,
                            std::vector<SplitOut *> &streams_snap, std::vector<SplitOut *> &dead_snap,
                            tt::UnwindUndo &stop_u, bool set_paused = false)
    {
        streams_snap.clear();
        dead_snap.clear();
        LONGLONG seg_start = 0, seg_stop = 0;
        double seg_rate = 1.0;
        {
            tt::UnwindLock l(lock_);
            if (streaming_ || stop_gen_ != gen || stop_pending_) return S_OK;
            std::vector<SplitOut *> act = fmt_ ? active() : std::vector<SplitOut *>{};
            if (act.empty()) {
                if (set_paused) { state_ = State_Paused; cond_broadcast(); }
                return S_OK;
            }
            LONGLONG target = start_ + t0_;
            av.av_seek_frame(fmt_, -1, target / 10, AVSEEK_FLAG_BACKWARD);
            {
                tt::SysvScopedLock ql(q_lock_);
                if (demux_pkt_) av.av_packet_free(&demux_pkt_);
                for (auto *o : outs_) {
                    if (o->cur_pkt_) av.av_packet_free(&o->cur_pkt_);
                    for (auto *pkt : o->q_) av.av_packet_free(&pkt);
                    o->q_.clear();
                }
            }
            streams_.clear();
            if (!tt::try_vec_grow(streams_, act.size()) ||
                !tt::try_vec_grow(dead_snap, act.size()) ||
                !tt::try_vec_grow(streams_snap, act.size())) {
                return E_OUTOFMEMORY;
            }
            for (auto *o : act) {
                /* a stream whose decoder does not open ends at once (bug: its thread ran with no decoder) */
                if (!o->dec_ && !o->raw_ && !o->open_decoder()) { dead_snap.push_back(o); continue; }
                streams_.push_back(o);
                if (o->dec_) av.avcodec_flush_buffers(o->dec_);
                o->palette_due_ = true;
                if (o->swr_) av.swr_free(&o->swr_);
                o->next_audio_ = -1;
                o->eof_ = false;
                o->discont_ = true;
            }
            streams_snap.assign(streams_.begin(), streams_.end());
            seg_start = start_; seg_stop = stop_; seg_rate = rate_;
            quit_ = false;
            has_video_ = false;
            for (auto *o : streams_) has_video_ = has_video_ || o->video_;
            delivered_ = 0;
            position_ = start_;
        }
        for (auto *o : streams_snap) {
            IPin_ *peer = nullptr;
            if (o->ConnectedTo(&peer) >= 0 && peer) {
                refs.hold(peer);
                if (tt_probe_com_slots(peer, { 17 })) { tt::AppCall app; peer->NewSegment(seg_start, seg_stop, seg_rate); }
            }
        }
        for (auto *o : dead_snap) {
            tt_log("dshow: no decoder for stream %d of the splitter\n", o->index_);
            IPin_ *peer = nullptr;
            if (o->ConnectedTo(&peer) >= 0 && peer) {
                refs.hold(peer);
                if (tt_probe_com_slots(peer, { 17 })) { tt::AppCall app; peer->NewSegment(seg_start, seg_stop, seg_rate); }
            }
        }
        bool spawn_failed = false;
        {
            tt::UnwindLock l(lock_);
            if (streaming_ || !fmt_ || stop_gen_ != gen || stop_pending_) return S_OK;
            /* Drop pins disconnected during unlocked NewSegment while still State_Stopped. */
            streams_.erase(std::remove_if(streams_.begin(), streams_.end(),
                                          [](SplitOut *o) { return !o->peer_; }), streams_.end());
            dead_snap.erase(std::remove_if(dead_snap.begin(), dead_snap.end(),
                                           [](SplitOut *o) { return !o->peer_; }), dead_snap.end());
            /* Publish State_Paused BEFORE spawning threads so Disconnect() cannot race live workers. */
            if (set_paused) {
                state_ = State_Paused;
                cond_broadcast();
            }
            if (streams_.empty() && dead_snap.empty()) return S_OK;
            streaming_ = true;
            if (!streams_.empty()) {
                demux_ = thread_start(demux, this);
                if (!demux_) spawn_failed = true;
            }
            if (!spawn_failed) {
                for (auto *o : streams_) {
                    o->thread_ = thread_start(SplitOut::thread, o);
                    if (!o->thread_) { spawn_failed = true; break; }
                }
            }
            if (!spawn_failed) {
                /* the end of stream from the pin's own thread: a paused renderer holds EndOfStream until Run */
                for (auto *o : dead_snap) {
                    o->thread_ = thread_start(SplitOut::thread, o);
                    if (!o->thread_) { spawn_failed = true; break; }
                }
            }
            if (spawn_failed) {
                tt::SysvScopedLock ql(q_lock_);
                quit_ = true;
                for (auto *o : streams_) o->eof_ = true;
                pthread_cond_broadcast(&q_cond_);
            }
        }
        if (spawn_failed) {
            stop_streaming(stop_u);
            if (set_paused) {
                tt::UnwindLock l(lock_);
                if (stop_gen_ == gen && !stop_pending_ && state_ == State_Paused) {
                    state_ = State_Stopped;
                    cond_broadcast();
                }
            }
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    static void stop_streaming_undo(void *p)
    {
        auto *s = static_cast<Splitter *>(p);
        if (!s) return;
        tt::PlainAnyLock l(s->lock_);
        s->stopping_ = false;
        bool any = s->demux_ != nullptr;
        for (auto *o : s->outs_) if (o->thread_) any = true;
        if (!any) {
            s->streaming_ = false;
            if (s->stop_pending_) {
                s->state_ = State_Stopped;
                s->stop_pending_ = false;
                s->cond_broadcast_plain();
            }
        }
    }
    static void stop_pending_undo(void *p)
    {
        auto *s = static_cast<Splitter *>(p);
        if (!s) return;
        tt::PlainAnyLock l(s->lock_);
        s->stop_pending_ = false;
        s->cond_broadcast_plain();
    }
    void stop_streaming()
    {
        tt::UnwindUndo undo(nullptr, stop_streaming_undo, /*at_end=*/true);
        stop_streaming(undo);
    }
    void stop_streaming(tt::UnwindUndo &undo)
    {
        {
            /* lock_ is an unregistered recursive mutex: UnwindLock prevents PlainLock deadlock on TerminateThread,
             * and NoStop pairs flag transitions with undo.held() atomically (H48-TER-07). */
            tt::UnwindLock l(lock_);
            if (!streaming_ || stopping_) return;
            {
                tt::NoStop ns;
                stopping_ = true;   /* the joins handle sent messages: the program can call Stop, Run or a seek again */
                undo.held(this);
            }
            {
                tt::SysvScopedLock ql(q_lock_);
                quit_ = true;
                pthread_cond_broadcast(&q_cond_);
            }
        }
        /* Wait without closing on SEH unwind: keep each handle open in demux_/o->thread_ until thread_wait returns. */
        for (;;) {
            HANDLE h = nullptr;
            {
                tt::UnwindLock l(lock_);
                if (demux_) h = demux_;
                else {
                    for (auto *o : outs_) if (o->thread_) { h = o->thread_; break; }
                }
            }
            if (!h) break;
            thread_wait(h);
            bool own = false;
            {
                tt::UnwindLock l(lock_);
                if (demux_ == h) { demux_ = nullptr; own = true; }
                else for (auto *o : outs_) if (o->thread_ == h) { o->thread_ = nullptr; own = true; break; }
            }
            if (own) w32.CloseHandle(h);
        }
        {
            tt::UnwindLock l(lock_);
            if (demux_pkt_) av.av_packet_free(&demux_pkt_);
            for (auto *o : outs_) {
                if (o->cur_pkt_) av.av_packet_free(&o->cur_pkt_);
                for (auto *p : o->q_) av.av_packet_free(&p);
                o->q_.clear();
            }
            {
                tt::NoStop ns;
                streaming_ = stopping_ = false;
                if (stop_pending_) {
                    state_ = State_Stopped;
                    stop_pending_ = false;
                    cond_broadcast();
                }
                undo.held(nullptr);
            }
        }
    }
    /* Override Stop/Pause/Run directly so lock_ is never held across Decommit/Commit,
     * NewSegment, or message-pumping thread_join (prevents AB-BA deadlock with downstream Receive). */
    HRESULT WINAPI Stop() override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::CallRefs refs;
        tt::BoxVec<IMemAllocator_ *> allocs_b;
        tt::BoxVec<SplitOut *> outs_b;
        tt::UnwindUndo weak_u(nullptr, ds::weak_pin_undo, /*at_end=*/true);
        tt::UnwindUndo pending_undo(nullptr, stop_pending_undo, /*at_end=*/true);
        tt::UnwindUndo stop_u(nullptr, stop_streaming_undo, /*at_end=*/true);
        tt::UnwindLock sl(state_lock_);
        {
            tt::UnwindLock l(lock_);
            stop_gen_++;   /* cancel any in-flight Pause/Run transition (e.g. re-entrant Stop in Commit/NewSegment) */
            if (state_ == State_Stopped && !streaming_) return S_OK;
            /* Defer state_ = State_Stopped until workers are joined so concurrent Disconnect()
             * returns VFW_E_NOT_STOPPED instead of tearing down fmt_/dec_/alloc_ under live threads. */
            if (!stop_pending_) {
                tt::NoStop ns;
                stop_pending_ = true;
                pending_undo.held(this);
            }
        }
        if (allocs_b.v && outs_b.v) {
            snap_allocs(refs, *allocs_b.v, *outs_b.v, weak_u);
            for (auto *a : *allocs_b.v) { tt::AppCall app; a->Decommit(); }
        }
        stop_streaming(stop_u);
        {
            tt::UnwindLock l(lock_);
            tt::NoStop ns;
            if (!stopping_ && stop_pending_) {
                state_ = State_Stopped;
                stop_pending_ = false;
                cond_broadcast();
            }
            pending_undo.end();
        }
        return S_OK;
    }
    HRESULT pause_locked(tt::CallRefs &refs, std::vector<IMemAllocator_ *> &allocs,
                         std::vector<SplitOut *> &outs, std::vector<SplitOut *> &streams_snap,
                         std::vector<SplitOut *> &dead_snap, tt::UnwindUndo &weak_u,
                         tt::UnwindUndo &stop_u)
    {
        bool from_stop = false;
        uint32_t gen = 0;
        {
            tt::UnwindLock l(lock_);
            if (state_ == State_Paused) return S_OK;
            from_stop = (state_ == State_Stopped);
            gen = stop_gen_;
        }
        if (from_stop) {
            allocs.clear();
            snap_allocs(refs, allocs, outs, weak_u);
            for (auto *a : allocs) { tt::AppCall app; a->Commit(); }
            HRESULT shr = start_streaming(gen, refs, streams_snap, dead_snap, stop_u, true);
            bool cancelled = false;
            { tt::UnwindLock l(lock_); cancelled = (stop_gen_ != gen || stop_pending_); }
            if (cancelled || shr < 0) {
                for (auto *a : allocs) { tt::AppCall app; a->Decommit(); }
            }
            if (shr < 0) return shr;
        } else {
            tt::UnwindLock l(lock_);
            if (stop_gen_ == gen && !stop_pending_) {
                state_ = State_Paused;
                cond_broadcast();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::CallRefs refs;
        tt::BoxVec<IMemAllocator_ *> allocs_b;
        tt::BoxVec<SplitOut *> outs_b, streams_b, dead_b;
        if (!allocs_b.v || !outs_b.v || !streams_b.v || !dead_b.v) return E_OUTOFMEMORY;
        tt::UnwindUndo weak_u(nullptr, ds::weak_pin_undo, /*at_end=*/true);
        tt::UnwindUndo stop_u(nullptr, stop_streaming_undo, /*at_end=*/true);
        tt::UnwindLock sl(state_lock_);
        return pause_locked(refs, *allocs_b.v, *outs_b.v, *streams_b.v, *dead_b.v, weak_u, stop_u);
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::CallRefs refs;
        tt::BoxVec<IMemAllocator_ *> allocs_b;
        tt::BoxVec<SplitOut *> outs_b, streams_b, dead_b;
        if (!allocs_b.v || !outs_b.v || !streams_b.v || !dead_b.v) return E_OUTOFMEMORY;
        tt::UnwindUndo weak_u(nullptr, ds::weak_pin_undo, /*at_end=*/true);
        tt::UnwindUndo stop_u(nullptr, stop_streaming_undo, /*at_end=*/true);
        tt::UnwindLock sl(state_lock_);
        bool from_stop = false;
        uint32_t gen = 0;
        {
            tt::UnwindLock l(lock_);
            from_stop = (state_ == State_Stopped);
            gen = stop_gen_;
        }
        if (from_stop) {
            HRESULT hr = pause_locked(refs, *allocs_b.v, *outs_b.v, *streams_b.v, *dead_b.v, weak_u, stop_u);
            if (hr < 0) return hr;
        }
        {
            tt::UnwindLock l(lock_);
            if (stop_gen_ != gen || stop_pending_) return S_OK;
            BaseFilter::start_ = start;
            if (state_ == State_Running) return S_OK;
            state_ = State_Running;
            cond_broadcast();
        }
        return S_OK;
    }
    /* a new position while streaming: flush, seek, new segment (state_lock_ held, lock_ not held) */
    HRESULT restart(tt::CallRefs &refs, std::vector<IPin_ *> &peers,
                    std::vector<SplitOut *> &streams_snap, std::vector<SplitOut *> &dead_snap,
                    tt::UnwindUndo &stop_u)
    {
        peers.clear();
        uint32_t gen = 0;
        {
            std::vector<SplitOut *> act;
            {
                tt::UnwindLock l(lock_);
                if (state_ == State_Stopped || !streaming_) return S_OK;
                gen = stop_gen_;
                act = active();
            }
            for (auto *o : act) {
                IPin_ *p = nullptr;
                if (o->ConnectedTo(&p) >= 0 && p) {
                    refs.hold(p);
                    if (tt::try_vec_grow(peers, peers.size() + 1)) peers.push_back(p);
                }
            }
        }
        for (auto *p : peers) {
            if (tt_probe_com_slots(p, { 15 })) { tt::AppCall app; p->BeginFlush(); }
        }
        stop_streaming(stop_u);
        for (auto *p : peers) {
            if (tt_probe_com_slots(p, { 16 })) { tt::AppCall app; p->EndFlush(); }
        }
        bool resume = false;
        {
            tt::UnwindLock l(lock_);
            resume = (state_ != State_Stopped && stop_gen_ == gen && !stop_pending_);
        }
        return resume ? start_streaming(gen, refs, streams_snap, dead_snap, stop_u) : S_OK;   /* a message handled in the join can have stopped the filter */
    }
};

SplitOut::SplitOut(Splitter *s, int index, AVStream *st, const WCHAR *name)
    : OutputPin(s, name), s_(s), index_(index), st_(st), video_(st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO) {}
HRESULT SplitOut::query_extra(const GUID &iid, void **out)
{
    if (iid == IID_IMediaSeeking) return tt::com_publish(out, &s_->seeking_, this);
    if (!tt::com_clear(out)) return E_POINTER;
    return E_NOINTERFACE;
}
HRESULT SplitOut::get_type(int i, AM_MEDIA_TYPE *mt)
{
    memset(mt, 0, sizeof *mt);
    if (!st_) return VFW_S_NO_MORE_ITEMS;
    AVCodecParameters *cp = st_->codecpar;
    if (video_) {
        if (i < 0 || i >= (int)(sizeof video_formats / sizeof *video_formats)) return VFW_S_NO_MORE_ITEMS;
        const OutFormat *f = &video_formats[i];
        struct { VIDEOINFOHEADER_ v; DWORD masks[3]; } vi = {};
        AVRational fr = st_->avg_frame_rate.num ? st_->avg_frame_rate : st_->r_frame_rate;
        if (fr.num > 0 && fr.den > 0) vi.v.AvgTimePerFrame = (REFERENCE_TIME)(1e7 * fr.den / fr.num);
        vi.v.dwBitRate = (DWORD)(cp->bit_rate > 0 ? cp->bit_rate : 0);
        BITMAPINFOHEADER_ &b = vi.v.bmiHeader;
        /* planar formats: biWidth is the stride (even for NV12), rcSource the picture */
        LONG bw = f->rgb || f->bpp == 16 ? cp->width : plane_stride(f, cp->width);
        LONG img = image_size(f, cp->width, cp->height);
        if (bw <= 0 || img <= 0) return E_FAIL;
        b.biSize = sizeof b; b.biWidth = bw; b.biHeight = cp->height;
        if (b.biWidth != cp->width) vi.v.rcSource = vi.v.rcTarget = { 0, 0, cp->width, cp->height }; b.biPlanes = 1; b.biBitCount = (WORD)f->bpp;
        b.biCompression = f->compression; b.biSizeImage = (DWORD)img;
        ULONG size = sizeof vi.v;
        if (f->compression == 3) { vi.masks[0] = 0xF800; vi.masks[1] = 0x07E0; vi.masks[2] = 0x001F; size = sizeof vi; }
        mt->majortype = MEDIATYPE_Video; mt->subtype = *f->sub;
        mt->bFixedSizeSamples = TRUE; mt->lSampleSize = b.biSizeImage;
        return mt_set_format(mt, FORMAT_VideoInfo, &vi, size);
    }
    if (i != 0) return VFW_S_NO_MORE_ITEMS;
    WAVEFORMATEX_DS wf = {};
    int ch = cp->ch_layout.nb_channels > 2 ? 2 : cp->ch_layout.nb_channels;
    wf.wFormatTag = 1; wf.nChannels = (WORD)ch; wf.nSamplesPerSec = (DWORD)cp->sample_rate; wf.wBitsPerSample = 16;
    wf.nBlockAlign = (WORD)(2 * ch); wf.nAvgBytesPerSec = wf.nBlockAlign * wf.nSamplesPerSec;
    mt->majortype = MEDIATYPE_Audio; mt->subtype = MEDIASUBTYPE_PCM;
    mt->bFixedSizeSamples = TRUE; mt->lSampleSize = wf.nBlockAlign;
    return mt_set_format(mt, FORMAT_WaveFormatEx, &wf, sizeof wf);
}
HRESULT SplitOut::check_type(const AM_MEDIA_TYPE *mt)
{
    if (!st_) return S_FALSE;
    AM_MEDIA_TYPE snap{};
    if (!mt || !tt_peek_copy(&snap, mt, sizeof(snap))) return S_FALSE;
    AVCodecParameters *cp = st_->codecpar;
    if (video_) {
        if (!(snap.majortype == MEDIATYPE_Video)) return S_FALSE;
        const OutFormat *f = video_format(snap.subtype);
        if (!f || !snap.pbFormat) return S_FALSE;
        BITMAPINFOHEADER_ b{};
        bool has_b = false;
        if ((snap.formattype == FORMAT_VideoInfo || snap.formattype == FORMAT_MPEGVideo) &&
            snap.cbFormat >= sizeof(VIDEOINFOHEADER_)) {
            has_b = tt_peek_copy(&b, snap.pbFormat + offsetof(VIDEOINFOHEADER_, bmiHeader), sizeof(b));
        } else if (snap.formattype == FORMAT_VideoInfo2 && snap.cbFormat >= sizeof(VIDEOINFOHEADER2_)) {
            has_b = tt_peek_copy(&b, snap.pbFormat + offsetof(VIDEOINFOHEADER2_, bmiHeader), sizeof(b));
        }
        if (!has_b || b.biHeight == INT32_MIN) return S_FALSE;
        LONG h = b.biHeight < 0 ? -b.biHeight : b.biHeight;
        if (h != cp->height || b.biWidth < cp->width) return S_FALSE;
        if (b.biBitCount != f->bpp) return S_FALSE;
        if (image_size(f, b.biWidth, h) <= 0) return S_FALSE;
        return S_OK;
    }
    if (!(snap.majortype == MEDIATYPE_Audio) || !(snap.formattype == FORMAT_WaveFormatEx) || snap.cbFormat < 16 || !snap.pbFormat) return S_FALSE;
    WAVEFORMATEX_DS wf{};
    if (!tt_peek_copy(&wf, snap.pbFormat, 16)) return S_FALSE;
    bool pcm = snap.subtype == MEDIASUBTYPE_PCM && wf.wFormatTag == 1 && (wf.wBitsPerSample == 8 || wf.wBitsPerSample == 16);
    bool fl = snap.subtype == MEDIASUBTYPE_IEEE_FLOAT && wf.wFormatTag == 3 && wf.wBitsPerSample == 32;
    if (!pcm && !fl) return S_FALSE;
    if (wf.nChannels < 1 || wf.nChannels > 8 || !wf.nSamplesPerSec || wf.nBlockAlign != wf.nChannels * wf.wBitsPerSample / 8) return S_FALSE;
    return S_OK;
}
void SplitOut::buffer_props(ALLOCATOR_PROPERTIES *p)
{
    p->cbAlign = 1; p->cbPrefix = 0;
    if (video_) {
        /* the connected format's real size (an application's type may leave lSampleSize 0) */
        const OutFormat *f = video_format(mt_.subtype);
        const BITMAPINFOHEADER_ *b = mt_bih(&mt_);
        LONG need = (f && b && b->biHeight != INT32_MIN) ? image_size(f, b->biWidth, b->biHeight < 0 ? -b->biHeight : b->biHeight) : 0;
        p->cBuffers = 4;
        p->cbBuffer = (LONG)mt_.lSampleSize > need ? (LONG)mt_.lSampleSize : need;
        return;
    }
    const WAVEFORMATEX_DS *wf = (const WAVEFORMATEX_DS *)mt_.pbFormat;
    p->cBuffers = 8;
    p->cbBuffer = (LONG)(wf->nAvgBytesPerSec / 10);   /* 100 ms */
    if (p->cbBuffer < 4096) p->cbBuffer = 4096;
    p->cbBuffer -= p->cbBuffer % wf->nBlockAlign;
}
HRESULT SplitOut::on_connect(IPin_ *peer)
{
    HRESULT hr = OutputPin::on_connect(peer);
    if (hr < 0) return hr;
    if (video_) {
        const BITMAPINFOHEADER_ *b = mt_bih(&mt_);
        of_ = video_format(mt_.subtype);
        ow_ = st_->codecpar->width; oh_ = st_->codecpar->height;
        dst_w_ = b->biWidth; dst_h_ = oh_; off_x_ = 0; off_y_ = 0;
        bottom_up_ = of_->rgb && b->biHeight > 0;
        ostride_ = plane_stride(of_, b->biWidth);
        osize_ = image_size(of_, b->biWidth, oh_);
        if (ostride_ <= 0 || osize_ <= 0) return VFW_E_TYPE_NOT_ACCEPTED;
    } else {
        const WAVEFORMATEX_DS *wf = (const WAVEFORMATEX_DS *)mt_.pbFormat;
        ofmt_ = wf->wFormatTag == 3 ? AV_SAMPLE_FMT_FLT : wf->wBitsPerSample == 8 ? AV_SAMPLE_FMT_U8 : AV_SAMPLE_FMT_S16;
        orate_ = (int)wf->nSamplesPerSec; och_ = wf->nChannels; oblock_ = wf->nBlockAlign;
    }
    return S_OK;
}
bool SplitOut::open_decoder()
{
    if (const char *f = getenv("TITANIA_TEST_DSHOW_DECODER_FAIL"))   /* tests: "video" or "audio" does not open */
        if (!strcmp(f, video_ ? "video" : "audio")) return false;
    const AVCodec *c = av.avcodec_find_decoder(st_->codecpar->codec_id);
    if (!c) return raw_ = tt_av_raw_format(st_->codecpar) != AV_PIX_FMT_NONE;   /* the bundled FFmpeg has no rawvideo decoder */
    dec_ = av.avcodec_alloc_context3(c);
    if (!dec_ || av.avcodec_parameters_to_context(dec_, st_->codecpar) < 0) { if (dec_) av.avcodec_free_context(&dec_); return false; }
    dec_->pkt_timebase = st_->time_base;
    if (av.avcodec_open2(dec_, c, nullptr) < 0) { av.avcodec_free_context(&dec_); return false; }
    return true;
}
/* FFmpeg's AVI reader gives the colours with the first packet of the file only, and the seek before each run drops that one */
void SplitOut::add_palette(AVPacket *pkt)
{
    palette_due_ = false;
    const AVCodecParameters *cp = st_->codecpar;
    if (!video_ || cp->bits_per_coded_sample < 1 || cp->bits_per_coded_sample > 8 || cp->extradata_size < 4 || strcmp(s_->fmt_->iformat->name, "avi")) return;
    for (int i = 0; i < pkt->side_data_elems; i++) if (pkt->side_data[i].type == AV_PKT_DATA_PALETTE) return;
    const size_t have = (size_t)cp->extradata_size / 4, all = 1u << cp->bits_per_coded_sample, n = have < all ? have : all;
    tt_av_packet_palette(av, pkt, cp->extradata + cp->extradata_size - n * 4, n);   /* (the end of the stream's format) */
}
int SplitOut::deliver_video(AVFrame *f, LONGLONG t, LONGLONG dur)
{
    IMediaSample_ *smp = nullptr;
    if (get_buffer(&smp) < 0 || !smp) return 1;
    tt::CallRefs refs;
    refs.hold(smp, [](void *x) { tt::com_release_safe(static_cast<IMediaSample_ *>(x)); });
    if (!tt_probe_com_slots(smp, { 3, 4, 6, 8, 12, 13, 16, 18 })) return 1;
    /* Honor dynamic downstream format changes (e.g. DirectDrawMediaStream's top-down pitched surface sample). */
    AM_MEDIA_TYPE *dmt = nullptr;
    HRESULT ghr = S_FALSE;
    { tt::AppCall ac; ghr = smp->GetMediaType(&dmt); }
    AM_MEDIA_TYPE dmt_snap{};
    if (ghr == S_OK && dmt && tt_probe_peek_copy(&dmt_snap, dmt, sizeof(dmt_snap))) {
        refs.hold(dmt, [](void *x) { if (tt_mem_writable(x, sizeof(AM_MEDIA_TYPE))) mt_delete(static_cast<AM_MEDIA_TYPE *>(x)); });
        const OutFormat *df = (dmt_snap.majortype == MEDIATYPE_Video) ? video_format(dmt_snap.subtype) : nullptr;
        BITMAPINFOHEADER_ db_snap{};
        VIDEOINFOHEADER_ dv_snap{};
        bool has_db = false, has_dv = false;
        if (df && dmt_snap.pbFormat) {
            if ((dmt_snap.formattype == FORMAT_VideoInfo || dmt_snap.formattype == FORMAT_MPEGVideo) &&
                dmt_snap.cbFormat >= sizeof(VIDEOINFOHEADER_) &&
                tt_probe_peek_copy(&dv_snap, dmt_snap.pbFormat, sizeof(dv_snap))) {
                db_snap = dv_snap.bmiHeader;
                has_db = true;
                has_dv = (dmt_snap.formattype == FORMAT_VideoInfo);
            } else if (dmt_snap.formattype == FORMAT_VideoInfo2 &&
                       dmt_snap.cbFormat >= sizeof(VIDEOINFOHEADER2_)) {
                VIDEOINFOHEADER2_ dv2{};
                if (tt_probe_peek_copy(&dv2, dmt_snap.pbFormat, sizeof(dv2))) {
                    db_snap = dv2.bmiHeader;
                    has_db = true;
                }
            }
        }
        if (df && has_db && db_snap.biWidth > 0 && db_snap.biHeight != 0 && db_snap.biHeight != INT32_MIN &&
            db_snap.biBitCount == df->bpp) {
            LONG dh = db_snap.biHeight < 0 ? -db_snap.biHeight : db_snap.biHeight;
            LONG ds = plane_stride(df, db_snap.biWidth);
            LONG dsz = image_size(df, db_snap.biWidth, dh);
            if (ds > 0 && dsz > 0) {
                if (df != of_ && sws_) { av.sws_freeContext(sws_); sws_ = nullptr; }
                of_ = df;
                bottom_up_ = df->rgb && db_snap.biHeight > 0;
                ostride_ = ds;
                osize_ = dsz;
                dst_w_ = db_snap.biWidth;
                dst_h_ = dh;
                off_x_ = 0; off_y_ = 0;
                LONG tw = (st_ && st_->codecpar->width > 0 && st_->codecpar->width <= dst_w_) ? st_->codecpar->width : dst_w_;
                LONG th = (st_ && st_->codecpar->height > 0 && st_->codecpar->height <= dst_h_) ? st_->codecpar->height : dst_h_;
                if ((df->rgb || df->bpp == 16) && has_dv) {
                    if (dv_snap.rcTarget.right > dv_snap.rcTarget.left && dv_snap.rcTarget.bottom > dv_snap.rcTarget.top &&
                        dv_snap.rcTarget.left >= 0 && dv_snap.rcTarget.top >= 0 &&
                        dv_snap.rcTarget.right <= dst_w_ && dv_snap.rcTarget.bottom <= dst_h_) {
                        off_x_ = dv_snap.rcTarget.left;
                        off_y_ = dv_snap.rcTarget.top;
                        tw = dv_snap.rcTarget.right - dv_snap.rcTarget.left;
                        th = dv_snap.rcTarget.bottom - dv_snap.rcTarget.top;
                    }
                }
                if (tw != ow_ || th != oh_) {
                    if (sws_) { av.sws_freeContext(sws_); sws_ = nullptr; }
                    ow_ = tw; oh_ = th;
                }
            }
        }
        refs.undo(dmt);
    }
    if (sws_ && (sws_w_ != f->width || sws_h_ != f->height || sws_f_ != f->format)) { av.sws_freeContext(sws_); sws_ = nullptr; }
    if (!sws_) {
        const char *tf = getenv("TITANIA_TEST_DSHOW_DECODER_FAIL");   /* tests: "scaler" is not created */
        if (!tf || strcmp(tf, "scaler"))
            sws_ = av.sws_getContext(f->width, f->height, (AVPixelFormat)f->format, (int)ow_, (int)oh_, of_->pix, SWS_BILINEAR, nullptr, nullptr, nullptr);
        sws_w_ = f->width; sws_h_ = f->height; sws_f_ = f->format;
        if (!sws_) {
            /* an error, and the end of this stream (bug: the thread just stopped, the graph never completed) */
            refs.undo(smp);
            s_->notify(EC_ERRORABORT, E_FAIL, 0);
            return 2;
        }
    }
    BYTE *p = nullptr;
    HRESULT phr = E_FAIL;
    LONG smp_sz = 0;
    { tt::AppCall ac; phr = smp->GetPointer(&p); if (phr >= 0 && p) smp_sz = smp->GetSize(); }
    if (phr < 0 || !p) return 1;
    LONG h = oh_, s = ostride_, need = osize_;
    if (need <= 0 || need > smp_sz || ow_ <= 0 || h <= 0 || off_x_ < 0 || off_y_ < 0 ||
        ow_ > dst_w_ - off_x_ || h > dst_h_ - off_y_) {
        /* the downstream allocator's buffers are too small: an error, and the end of this stream (bug: the
         * thread just stopped, so the graph never completed) */
        refs.undo(smp);
        s_->notify(EC_ERRORABORT, VFW_E_BUFFER_OVERFLOW, 0);
        return 2;
    }
    if (!tt_mem_writable(p, (size_t)need)) return 1;
    uint8_t *planes[4] = {}; int lines[4] = {};
    if (of_->rgb || of_->bpp == 16) {
        size_t xoff = (size_t)off_x_ * (size_t)(of_->bpp / 8);
        if (bottom_up_) { planes[0] = p + (size_t)(dst_h_ - 1 - off_y_) * (size_t)s + xoff; lines[0] = -s; }
        else { planes[0] = p + (size_t)off_y_ * (size_t)s + xoff; lines[0] = s; }
    } else if (of_->pix == AV_PIX_FMT_NV12) {
        planes[0] = p; lines[0] = s; planes[1] = p + (size_t)s * (size_t)dst_h_; lines[1] = s;
    } else {
        LONG cs = (s + 1) / 2, ch = (dst_h_ + 1) / 2;
        uint8_t *a = p + (size_t)s * (size_t)dst_h_, *b = a + (size_t)cs * (size_t)ch;
        bool yv12 = *of_->sub == MEDIASUBTYPE_YV12;
        planes[0] = p; lines[0] = s;
        planes[1] = yv12 ? b : a; planes[2] = yv12 ? a : b; lines[1] = lines[2] = cs;
    }
    tt_av_scale(sws_, f->data, f->linesize, f->height, of_->pix, (int)ow_, (int)oh_, planes, lines);
    REFERENCE_TIME st = (REFERENCE_TIME)((t - s_->start_) / s_->rate_), en = (REFERENCE_TIME)((t + dur - s_->start_) / s_->rate_);
    LONGLONG ms = t, me = t + dur;
    {
        tt::AppCall ac;
        smp->SetActualDataLength(need);
        smp->SetTime(&st, &en);
        smp->SetMediaTime(&ms, &me);
        smp->SetSyncPoint(TRUE);
        smp->SetDiscontinuity(discont_);
    }
    discont_ = false;
    HRESULT hr = deliver(smp);
    refs.undo(smp);
    __atomic_store_n(&s_->position_, t, __ATOMIC_RELAXED);
    __atomic_add_fetch(&s_->delivered_, 1, __ATOMIC_RELAXED);
    return hr == S_OK ? 0 : 1;
}
int SplitOut::deliver_audio(AVFrame *f, LONGLONG t)
{
    if (f->sample_rate <= 0 || f->ch_layout.nb_channels <= 0 || f->format < 0) return 0;
    uint64_t mask = f->ch_layout.order == AV_CHANNEL_ORDER_NATIVE ? f->ch_layout.u.mask : 0;
    if (swr_ && (swr_rate_ != f->sample_rate || swr_fmt_ != f->format ||
                 swr_ch_ != f->ch_layout.nb_channels || swr_order_ != (int)f->ch_layout.order ||
                 swr_mask_ != mask)) {
        av.swr_free(&swr_);
    }
    if (!swr_) {
        AVChannelLayout out;
        av.av_channel_layout_default(&out, och_);
        int r = av.swr_alloc_set_opts2(&swr_, &out, ofmt_, orate_, &f->ch_layout, (AVSampleFormat)f->format, f->sample_rate, 0, nullptr);
        av.av_channel_layout_uninit(&out);
        if (r < 0 || av.swr_init(swr_) < 0) { if (swr_) av.swr_free(&swr_); s_->notify(EC_ERRORABORT, E_FAIL, 0); return 2; }   /* as for the scaler */
        swr_rate_ = f->sample_rate;
        swr_fmt_ = f->format;
        swr_ch_ = f->ch_layout.nb_channels;
        swr_order_ = (int)f->ch_layout.order;
        swr_mask_ = mask;
    }
    int out_n = av.swr_get_out_samples(swr_, f->nb_samples);
    if (out_n < 0 || out_n > INT_MAX - 32 || oblock_ <= 0 || orate_ <= 0) return 0;
    int max = out_n + 32;
    if ((size_t)max > SIZE_MAX / (size_t)oblock_) return 0;
    size_t need = (size_t)max * (size_t)oblock_;
    if (need > audio_tmp_cap_) {
        uint8_t *nb = (uint8_t *)realloc(audio_tmp_, need);
        if (!nb) { s_->notify(EC_ERRORABORT, E_OUTOFMEMORY, 0); return 2; }
        audio_tmp_ = nb;
        audio_tmp_cap_ = need;
    }
    uint8_t *o = audio_tmp_;
    int got = av.swr_convert(swr_, &o, max, (const uint8_t **)f->extended_data, f->nb_samples);
    if (got <= 0) return 0;
    if (next_audio_ < 0 || t >= 0) next_audio_ = t >= 0 ? t : next_audio_;
    size_t bytes = (size_t)got * (size_t)oblock_, off = 0;
    while (off < bytes) {
        IMediaSample_ *smp = nullptr;
        if (get_buffer(&smp) < 0 || !smp) return 1;
        tt::CallRefs refs;
        refs.hold(smp, [](void *x) { tt::com_release_safe(static_cast<IMediaSample_ *>(x)); });
        if (!tt_probe_com_slots(smp, { 3, 4, 6, 8, 12, 16 })) return 1;
        BYTE *p = nullptr;
        HRESULT phr = E_FAIL;
        LONG sz = 0;
        { tt::AppCall ac; phr = smp->GetPointer(&p); if (phr >= 0 && p) sz = smp->GetSize(); }
        if (phr < 0 || !p) return 1;
        size_t n = sz > 0 ? (size_t)sz : 0;
        n -= n % (size_t)oblock_;
        if (!n) {
            refs.undo(smp);
            s_->notify(EC_ERRORABORT, VFW_E_BUFFER_OVERFLOW, 0);
            return 2;
        }
        if (n > bytes - off) n = bytes - off;
        if (!tt_poke_copy(p, audio_tmp_ + off, n)) return 1;
        LONGLONG ts = next_audio_, dur = (LONGLONG)((double)(n / oblock_) * 1e7 / orate_);
        REFERENCE_TIME st = (REFERENCE_TIME)((ts - s_->start_) / s_->rate_), en = (REFERENCE_TIME)((ts + dur - s_->start_) / s_->rate_);
        {
            tt::AppCall ac;
            smp->SetActualDataLength((LONG)n);
            smp->SetTime(&st, &en);
            smp->SetSyncPoint(TRUE);
            smp->SetDiscontinuity(discont_);
        }
        discont_ = false;
        HRESULT hr = deliver(smp);
        refs.undo(smp);
        next_audio_ = ts + dur;
        off += n;
        if (!s_->has_video_) __atomic_store_n(&s_->position_, ts, __ATOMIC_RELAXED);
        __atomic_add_fetch(&s_->delivered_, 1, __ATOMIC_RELAXED);
        if (hr != S_OK) return 1;
    }
    return 0;
}
int SplitOut::process(AVFrame *f)
{
    int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
    LONGLONG t = pts != AV_NOPTS_VALUE ? s_->media_time(pts, st_->time_base) : -1;
    if (video_) {
        LONGLONG dur = f->duration > 0 ? tt_av_to_100ns(f->duration, st_->time_base) : 0;
        if (dur <= 0) { REFERENCE_TIME ft = mt_frame_time(&mt_); dur = ft > 0 ? ft : 333333; }
        if (t < 0) t = __atomic_load_n(&s_->position_, __ATOMIC_RELAXED) + dur;
        if (s_->stop_ > 0 && t >= s_->stop_) return 2;
        if (t + dur <= s_->start_) return 0;   /* before the seek target */
        return deliver_video(f, t, dur);
    }
    LONGLONG dur = (LONGLONG)((double)f->nb_samples * 1e7 / (f->sample_rate > 0 ? f->sample_rate : 1));
    if (t >= 0 && s_->stop_ > 0 && t >= s_->stop_) return 2;
    if (t >= 0 && t + dur <= s_->start_) return 0;
    return deliver_audio(f, t);
}
void SplitOut::thread_undo(void *arg)
{
    SplitOut *o = static_cast<SplitOut *>(arg);
    if (!o || !o->s_) return;
    Splitter *s = o->s_;
    tt::PlainLock l(s->q_lock_);
    o->eof_ = true;
    pthread_cond_broadcast(&s->q_cond_);
}
void SplitOut::thread(void *p)
{
    SplitOut *o = (SplitOut *)p;
    Splitter *s = o->s_;
    tt::UnwindUndo undo(o, thread_undo, /*at_end=*/true);
    auto finish_q = [&]() {
        std::vector<AVPacket *> drop;
        {
            tt::SysvScopedLock ql(s->q_lock_);
            o->cur_pkt_ = nullptr;
            o->eof_ = true;
            while (!o->q_.empty() && tt::try_vec_grow(drop, drop.size() + 1u)) {
                drop.push_back(o->q_.front());
                o->q_.pop_front();
            }
            pthread_cond_broadcast(&s->q_cond_);
            undo.end();
        }
        for (auto *pkt : drop) av.av_packet_free(&pkt);
        drop.clear();
        for (;;) {
            AVPacket *pkt = nullptr;
            {
                tt::SysvScopedLock ql(s->q_lock_);
                if (o->q_.empty()) break;
                pkt = o->q_.front();
                o->q_.pop_front();
            }
            av.av_packet_free(&pkt);
        }
    };
    if (!o->dec_ && !o->raw_) { finish_q(); o->deliver_eos(); return; }   /* no decoder: nothing to stream */
    if (!o->frame_) o->frame_ = av.av_frame_alloc();
    AVFrame *f = o->frame_;
    if (!f) { finish_q(); s->notify(EC_ERRORABORT, E_OUTOFMEMORY, 0); o->deliver_eos(); return; }
    av.av_frame_unref(f);
    bool eos = false;
    for (;;) {
        AVPacket *pkt = nullptr;
        bool stop = false;
        {
            tt::SysvScopedLock ql(s->q_lock_);
            while (!s->quit_ && o->q_.empty() && !o->eof_ && !tt_process_only_exiter())
                tt_cond_wait_look(&s->q_cond_, &s->q_lock_);
            if (s->quit_ || tt_process_only_exiter()) stop = true;
            else if (!o->q_.empty()) { pkt = o->q_.front(); o->q_.pop_front(); o->cur_pkt_ = pkt; pthread_cond_broadcast(&s->q_cond_); }
        }
        if (stop) break;
        bool drain = !pkt;
        int res = 0;
        if (o->raw_) {
            if (pkt && tt_av_raw_frame(o->st_->codecpar, pkt, f)) res = o->process(f);   /* a short packet is dropped */
            av.av_frame_unref(f);
        } else {
            if (pkt && o->palette_due_) o->add_palette(pkt);
            av.avcodec_send_packet(o->dec_, pkt);   /* nullptr: drain */
            while (res == 0 && av.avcodec_receive_frame(o->dec_, f) >= 0) {
                res = o->process(f);
                av.av_frame_unref(f);
            }
        }
        if (pkt) {
            { tt::SysvScopedLock ql(s->q_lock_); o->cur_pkt_ = nullptr; }
            av.av_packet_free(&pkt);   /* (sets pkt to nullptr) */
        }
        if (res == 1) break;           /* downstream stopped taking samples */
        if (res == 2 || drain) { eos = true; break; }
    }
    av.av_frame_unref(f);
    finish_q();
    if (eos) o->deliver_eos();
}

/* lock_ held (ReceiveConnection): reader QI and open() run off lock_; relocks only to publish */
HRESULT SplitIn::on_connect(IPin_ *peer)
{
    if (!peer || !tt_probe_com_slots(peer, {})) return E_POINTER;
    HRESULT hr = E_NOINTERFACE;
    tt::CallMutexTempUnlock unl;
    unl.unlock(&filter_->lock_);
    {
        tt::CallRefs refs;
        IAsyncReader_ *r = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        GUID iid_ar = IID_IAsyncReader;
        asm volatile("" : "+m"(iid_ar));
        { tt::AppCall app; qhr = peer->QueryInterface(iid_ar, (void **)&r); }
        if (qhr >= 0 && r) {
            refs.hold(r, [](void *p) { tt::com_release_safe((IAsyncReader_ *)p); });
            if (!tt_probe_com_slots(r, { 7, 8 })) {
                hr = VFW_E_TYPE_NOT_ACCEPTED;
            } else {
                hr = ((Splitter *)filter_)->open(r, peer, unl, refs);
            }
        }
    }
    unl.relock();
    return hr;
}
void SplitIn::on_disconnect() { ((Splitter *)filter_)->remove_outputs(); }

HRESULT SplitSeeking::QueryInterface(const GUID &iid, void **out) { return s_->QueryInterface(iid, out); }
ULONG SplitSeeking::AddRef() { return s_->AddRef(); }
ULONG SplitSeeking::Release() { return s_->Release(); }
HRESULT WINAPI TT_NOSP SplitSeeking::GetDuration(LONGLONG *d)
{
    LONGLONG v = s_->duration_;
    return (d && tt_poke_copy(d, &v, sizeof(v))) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP SplitSeeking::GetStopPosition(LONGLONG *st)
{
    if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
    LONGLONG v;
    { tt::UnwindLock l(s_->lock_); v = s_->stop_; }
    return tt_poke_copy(st, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP SplitSeeking::GetCurrentPosition(LONGLONG *c)
{
    LONGLONG v = __atomic_load_n(&s_->position_, __ATOMIC_RELAXED);
    return (c && tt_poke_copy(c, &v, sizeof(v))) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP SplitSeeking::GetPositions(LONGLONG *cur, LONGLONG *stop)
{
    if ((cur && !tt_mem_writable(cur, sizeof(*cur))) || (stop && !tt_mem_writable(stop, sizeof(*stop))))
        return E_POINTER;
    LONGLONG vc = cur ? __atomic_load_n(&s_->position_, __ATOMIC_RELAXED) : 0;
    LONGLONG vs = 0;
    if (stop) { tt::UnwindLock l(s_->lock_); vs = s_->stop_; }
    if (cur && !tt_poke_copy(cur, &vc, sizeof(vc))) return E_POINTER;
    if (stop && !tt_poke_copy(stop, &vs, sizeof(vs))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI TT_NOSP SplitSeeking::GetAvailable(LONGLONG *e, LONGLONG *l)
{
    if ((e && !tt_mem_writable(e, sizeof(*e))) || (l && !tt_mem_writable(l, sizeof(*l)))) return E_POINTER;
    LONGLONG d = s_->duration_;
    if (e && !tt_poke_zero(e, sizeof(*e))) return E_POINTER;
    if (l && !tt_poke_copy(l, &d, sizeof(d))) return E_POINTER;
    return S_OK;
}
/* a guest LONGLONG SetPositions reads (positioning bits) or writes back (AM_SEEKING_ReturnTime) */
static bool seek_ptr_bad(LONGLONG *p, DWORD f)
{
    return p && (((f & AM_SEEKING_ReturnTime) && !tt_mem_writable(p, sizeof(*p))) ||
                 ((f & AM_SEEKING_PositioningBitsMask) && !tt_mem_readable(p, sizeof(*p))));
}
HRESULT SplitSeeking::SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf)
{
    DWORD cp = cf & AM_SEEKING_PositioningBitsMask, sp = sf & AM_SEEKING_PositioningBitsMask;
    if ((cp && !cur) || (sp && !stop) || seek_ptr_bad(cur, cf) || seek_ptr_bad(stop, sf)) return E_POINTER;
    LONGLONG in_cur = 0, in_stop = 0;
    if (cp && !tt_peek_copy(&in_cur, cur, sizeof in_cur)) return E_POINTER;
    if (sp && !tt_peek_copy(&in_stop, stop, sizeof in_stop)) return E_POINTER;
    tt::CallRefs refs;
    tt::BoxVec<IPin_ *> peers_b;
    tt::BoxVec<SplitOut *> streams_b, dead_b;
    if (!peers_b.v || !streams_b.v || !dead_b.v) return E_OUTOFMEMORY;
    tt::UnwindUndo stop_u(nullptr, Splitter::stop_streaming_undo, /*at_end=*/true);
    LONGLONG nc = 0, ns = 0;
    {
        tt::UnwindLock sl(s_->state_lock_);   /* restart() flushes the filters downstream off s_->lock_ */
        bool seek = false;
        {
            tt::UnwindLock l(s_->lock_);
            nc = s_->start_;
            ns = s_->stop_;
            if (cp == AM_SEEKING_AbsolutePositioning) nc = in_cur;
            else if (cp == AM_SEEKING_RelativePositioning) nc = __atomic_load_n(&s_->position_, __ATOMIC_RELAXED) + in_cur;
            else if (cp) return E_INVALIDARG;
            if (sp == AM_SEEKING_AbsolutePositioning) ns = in_stop;
            else if (sp == AM_SEEKING_RelativePositioning) ns = s_->stop_ + in_stop;
            else if (sp == AM_SEEKING_IncrementalPositioning) ns = nc + in_stop;
            if (nc < 0) nc = 0;
            if (s_->duration_ > 0 && nc > s_->duration_) nc = s_->duration_;
            if (ns > s_->duration_ && s_->duration_ > 0) ns = s_->duration_;
            seek = cp != 0;
            /* the same seek through another renderer (video and audio both pass it up): done once */
            if (seek && nc == s_->start_ && __atomic_load_n(&s_->delivered_, __ATOMIC_RELAXED) == 0 && ns == s_->stop_) seek = false;
            s_->start_ = nc; s_->stop_ = ns;
            if (seek) __atomic_store_n(&s_->position_, nc, __ATOMIC_RELAXED);
        }
        if (seek) {
            HRESULT hr = s_->restart(refs, *peers_b.v, *streams_b.v, *dead_b.v, stop_u);
            if (hr < 0) return hr;
        }
    }
    if (cp && (cf & AM_SEEKING_ReturnTime) && !tt_poke_copy(cur, &nc, sizeof nc)) return E_POINTER;
    if (sp && (sf & AM_SEEKING_ReturnTime) && !tt_poke_copy(stop, &ns, sizeof ns)) return E_POINTER;
    return S_OK;
}
HRESULT SplitSeeking::SetRate(double r)
{
    if (r <= 0) return E_INVALIDARG;
    tt::UnwindLock l(s_->lock_);
    s_->rate_ = r;
    return S_OK;
}
HRESULT WINAPI TT_NOSP SplitSeeking::GetRate(double *r)
{
    if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
    double v;
    { tt::UnwindLock l(s_->lock_); v = s_->rate_; }
    return tt_poke_copy(r, &v, sizeof(v)) ? S_OK : E_POINTER;
}

} // namespace

static HRESULT create_ffmpeg_splitter_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *s = new (std::nothrow) Splitter();
    if (!s || !s->in_) { delete s; return E_OUTOFMEMORY; }
    return tt::finish_agg(s, outer, g, out);
}
HRESULT create_ffmpeg_splitter(const GUID &iid, void **out)
{
    return create_ffmpeg_splitter_agg(nullptr, iid, out);
}
#else
static HRESULT create_ffmpeg_splitter_agg(tt::IUnknown *, const GUID &, void **out) { if (out && !tt::com_clear(out)) return E_POINTER; return REGDB_E_CLASSNOTREG; }
HRESULT create_ffmpeg_splitter(const GUID &, void **out) { if (out && !tt::com_clear(out)) return E_POINTER; return REGDB_E_CLASSNOTREG; }
#endif

} // namespace ds

TT_COM_CLASS_AGG(AsyncReader, CLSID_AsyncReader, ds::create_async_reader_agg)
TT_COM_CLASS_AGG(TtFFmpegSplitter, CLSID_TtFFmpegSplitter, ds::create_ffmpeg_splitter_agg)
