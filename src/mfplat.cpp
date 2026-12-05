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
#include "istream.h"
#include <pthread.h>
#include <math.h>
#include <deque>
#include <string>
#include <vector>


/* ================================================================== startup */

static int startups;
bool tt_mf_started(void) { return __atomic_load_n(&startups, __ATOMIC_ACQUIRE) > 0; }
static WINAPI HRESULT tt_MFStartup(ULONG version, DWORD flags)
{
    (void)flags;
    if ((version & 0xFFFF) != 0x0070 || ((version >> 16) != 1 && (version >> 16) != 2)) return MF_E_BAD_STARTUP_VERSION;
    __atomic_add_fetch(&startups, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}
void tt_mf_cancel_timed_items(void);
static WINAPI HRESULT tt_MFShutdown(void)
{
    int s = __atomic_load_n(&startups, __ATOMIC_ACQUIRE);
    while (s > 0 && !__atomic_compare_exchange_n(&startups, &s, s - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (s == 1) tt_mf_cancel_timed_items();
    return S_OK;
}
static WINAPI HRESULT tt_MFLockPlatform(void) { __atomic_add_fetch(&startups, 1, __ATOMIC_ACQ_REL); return S_OK; }
static WINAPI HRESULT tt_MFUnlockPlatform(void) { return tt_MFShutdown(); }

/* ================================================================== attributes */

#include "mf_attr.h"
using namespace tt_mfattr;

namespace {

class AttributeStore final : public Attributes<AttributeStore, IMFAttributes_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes }); }
};

class MediaType final : public Attributes<MediaType, IMFFormatMediaType_> {
    /* GetFormat results stay valid until the type is released: a pointer handed out is never freed
       while the type lives; an unchanged format returns the same block */
    std::vector<std::pair<void *, UINT>> formats_;
public:
    ~MediaType() { for (auto &f : formats_) tt_heap_free(f.first); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IMFVideoMediaType || iid == IID_IMFAudioMediaType)) {
            GUID major;
            *out = nullptr;
            if (GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || !(major == (iid == IID_IMFVideoMediaType ? MFMediaType_Video : MFMediaType_Audio)))
                return E_NOINTERFACE;
            *out = static_cast<IMFFormatMediaType_ *>(this);
            AddRef();
            return S_OK;
        }
        return qi(iid, out, { &IID_IMFAttributes, &IID_IMFMediaType });
    }
    const void *WINAPI GetFormat() override;
    HRESULT WINAPI GetVideoRepresentation(GUID, void **out, LONG) override { if (out) *out = nullptr; return MF_E_UNSUPPORTED_REPRESENTATION; }
    HRESULT WINAPI GetMajorType(GUID *major) override { if (!major) return E_POINTER; return GetGUID(MF_MT_MAJOR_TYPE, major); }
    HRESULT WINAPI IsCompressedFormat(BOOL *compressed) override
    {
        if (!compressed) return E_POINTER;
        UINT v = 0;
        if (GetUINT32(MF_MT_COMPRESSED, &v) >= 0) { *compressed = v != 0; return S_OK; }
        *compressed = !(GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &v) >= 0 && v);
        return S_OK;
    }
    HRESULT WINAPI IsEqual(IMFMediaType_ *other, DWORD *flags) override
    {
        if (!other || !flags) return E_POINTER;
        *flags = 0;
        GUID a, b;
        if (GetGUID(MF_MT_MAJOR_TYPE, &a) < 0 || other->GetGUID(MF_MT_MAJOR_TYPE, &b) < 0) return E_INVALIDARG;
        if (guid_eq(a, b)) *flags |= 1;   /* MF_MEDIATYPE_EQUAL_MAJOR_TYPES */
        bool sa = GetGUID(MF_MT_SUBTYPE, &a) >= 0, sb = other->GetGUID(MF_MT_SUBTYPE, &b) >= 0;
        if (sa == sb && (!sa || guid_eq(a, b))) *flags |= 2;   /* FORMAT_TYPES */
        /* format data: every item but the user data matches both ways */
        auto data_match = [&](IMFAttributes_ *x, IMFAttributes_ *y) {
            UINT n = 0; x->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                GUID k; PROPVARIANT pv; BOOL eq = FALSE;
                x->GetItemByIndex(i, &k, &pv);
                if (!guid_eq(k, MF_MT_USER_DATA)) y->CompareItem(k, pv, &eq); else eq = TRUE;
                ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv);
                if (!eq) return false;
            }
            return true;
        };
        if (data_match(this, other) && data_match(other, this)) *flags |= 4;   /* FORMAT_DATA */
        UINT la = 0, lb = 0;
        bool ua = GetBlobSize(MF_MT_USER_DATA, &la) >= 0, ub = other->GetBlobSize(MF_MT_USER_DATA, &lb) >= 0;
        if (ua == ub) {
            bool same = !ua;
            if (ua && la == lb) {
                std::vector<BYTE> x(la ? la : 1), y(lb ? lb : 1);
                GetBlob(MF_MT_USER_DATA, x.data(), la, nullptr); other->GetBlob(MF_MT_USER_DATA, y.data(), lb, nullptr);
                same = !memcmp(x.data(), y.data(), la);
            }
            if (same) *flags |= 8;   /* FORMAT_USER_DATA */
        }
        return *flags == 15 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetRepresentation(GUID, void **out) override { if (out) *out = nullptr; return MF_E_UNSUPPORTED_REPRESENTATION; }
    HRESULT WINAPI FreeRepresentation(GUID, void *) override { return MF_E_UNSUPPORTED_REPRESENTATION; }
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
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data) return E_INVALIDARG;
        *data = data_;
        if (max) *max = max_;
        if (cur) *cur = cur_;
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { return S_OK; }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = cur_; return S_OK; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = max_; return S_OK; }
};

class Sample;
/* IMFTrackedSample (MFCreateTrackedSample): a tear-off of the sample */
class TrackedIface final : public IMFTrackedSample_ {
public:
    Sample *s;
    explicit TrackedIface(Sample *o) : s(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetAllocator(IMFAsyncCallback_ *cb, tt::IUnknown *state) override;
};
class Sample final : public Attributes<Sample, IMFSample_> {
    DWORD flags_ = 0;
    LONGLONG time_ = 0, duration_ = 0;
    bool has_time_ = false, has_duration_ = false;
    std::vector<IMFMediaBuffer_ *> buffers_;
public:
    /* tracked samples: once only the async result's references are left (it holds the sample, and
     * the state when that is the sample), the allocator's callback runs with it on a work queue */
    bool tracked_ = false;
    TrackedIface tracked_iface_{ this };
    IMFAsyncResult_ *tracked_result_ = nullptr;
    ULONG tracked_refs_ = 0;
    ~Sample() { for (auto *b : buffers_) b->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (tracked_ && out && guid_eq(iid, IID_IMFTrackedSample)) { *out = &tracked_iface_; AddRef(); return S_OK; }
        return qi(iid, out, { &IID_IMFAttributes, &IID_IMFSample });
    }
    ULONG WINAPI Release() override;
    HRESULT set_allocator(IMFAsyncCallback_ *cb, tt::IUnknown *state);
    HRESULT WINAPI GetSampleFlags(DWORD *flags) override { if (!flags) return E_POINTER; *flags = flags_; return S_OK; }
    HRESULT WINAPI SetSampleFlags(DWORD flags) override { flags_ = flags; return S_OK; }
    HRESULT WINAPI GetSampleTime(LONGLONG *t) override { if (!t) return E_POINTER; if (!has_time_) return MF_E_NO_SAMPLE_TIMESTAMP; *t = time_; return S_OK; }
    HRESULT WINAPI SetSampleTime(LONGLONG t) override { time_ = t; has_time_ = true; return S_OK; }
    HRESULT WINAPI GetSampleDuration(LONGLONG *d) override { if (!d) return E_POINTER; if (!has_duration_) return MF_E_NO_SAMPLE_DURATION; *d = duration_; return S_OK; }
    HRESULT WINAPI SetSampleDuration(LONGLONG d) override { duration_ = d; has_duration_ = true; return S_OK; }
    HRESULT WINAPI GetBufferCount(DWORD *n) override { if (!n) return E_INVALIDARG; tt::ScopedLock l(lock_); *n = (DWORD)buffers_.size(); return S_OK; }
    HRESULT WINAPI GetBufferByIndex(DWORD i, IMFMediaBuffer_ **out) override
    {
        if (!out) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        *out = nullptr;
        if (i >= buffers_.size()) return E_INVALIDARG;
        *out = buffers_[i]; (*out)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI ConvertToContiguousBuffer(IMFMediaBuffer_ **out) override
    {
        std::vector<IMFMediaBuffer_ *> drop;
        {
            tt::ScopedLock l(lock_);
            if (out) *out = nullptr;
            if (buffers_.empty()) return E_UNEXPECTED_;
            if (buffers_.size() > 1) {   /* one buffer with everything, replacing the others */
                DWORD total = 0;
                GetTotalLength(&total);
                uint64_t need = (uint64_t)total + 16;
                if (need > SIZE_MAX) return E_OUTOFMEMORY;
                uint8_t *raw = (uint8_t *)calloc(1, (size_t)need);
                if (!raw) return E_OUTOFMEMORY;
                IMFMediaBuffer_ *b = new MemoryBuffer(raw, total, 15);
                CopyToBuffer(b);
                drop.swap(buffers_);
                buffers_.push_back(b);
            }
            if (out) { *out = buffers_[0]; (*out)->AddRef(); }
        }
        for (auto *x : drop) x->Release();
        return S_OK;
    }
    HRESULT WINAPI AddBuffer(IMFMediaBuffer_ *b) override { if (!b) return E_INVALIDARG; tt::ScopedLock l(lock_); b->AddRef(); buffers_.push_back(b); return S_OK; }
    HRESULT WINAPI RemoveBufferByIndex(DWORD i) override
    {
        IMFMediaBuffer_ *drop = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (i >= buffers_.size()) return E_INVALIDARG;
            drop = buffers_[i];
            buffers_.erase(buffers_.begin() + i);
        }
        drop->Release();
        return S_OK;
    }
    HRESULT WINAPI RemoveAllBuffers() override
    {
        std::vector<IMFMediaBuffer_ *> drop;
        {
            tt::ScopedLock l(lock_);
            drop.swap(buffers_);
        }
        for (auto *b : drop) b->Release();
        return S_OK;
    }
    HRESULT WINAPI GetTotalLength(DWORD *len) override
    {
        if (!len) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        DWORD t = 0;
        for (auto *b : buffers_) { DWORD n = 0; b->GetCurrentLength(&n); t += n; }
        *len = t;
        return S_OK;
    }
    HRESULT WINAPI CopyToBuffer(IMFMediaBuffer_ *dst) override
    {
        if (!dst) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        DWORD total = 0, max = 0;
        GetTotalLength(&total);
        BYTE *out;
        dst->Lock(&out, &max, nullptr);
        if (total > max) { dst->Unlock(); return MF_E_BUFFERTOOSMALL; }
        DWORD off = 0;
        for (auto *b : buffers_) {
            BYTE *p; DWORD n = 0;
            b->Lock(&p, nullptr, &n);
            memcpy(out + off, p, n);
            b->Unlock();
            off += n;
        }
        dst->Unlock();
        dst->SetCurrentLength(total);
        return S_OK;
    }
};

/* ================================================================== async results and work items */

/* answers only our own results, which carry their callback in a field */
const GUID IID_TT_AsyncResult = { 0x2f1c9a6e, 0x5b3d, 0x4e8a, { 0x9c, 0x71, 0x0d, 0x4e, 0x6b, 0x2a, 0x13, 0xf5 } };
class AsyncResult final : public tt::Com<AsyncResult, IMFAsyncResult_> {
public:
    tt::IUnknown *object, *state;
    IMFAsyncCallback_ *callback;
    HRESULT status = S_OK;
    AsyncResult(tt::IUnknown *o, IMFAsyncCallback_ *cb, tt::IUnknown *s) : object(o), state(s), callback(cb)
    { if (o) o->AddRef(); if (s) s->AddRef(); if (cb) cb->AddRef(); }
    ~AsyncResult() { if (object) object->Release(); if (state) state->Release(); if (callback) callback->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && guid_eq(iid, IID_TT_AsyncResult)) { *out = this; AddRef(); return S_OK; }
        return qi(iid, out, { &IID_IMFAsyncResult });
    }
    HRESULT WINAPI GetState(tt::IUnknown **s) override { if (!s) return E_INVALIDARG; *s = state; if (!state) return E_POINTER; state->AddRef(); return S_OK; }
    HRESULT WINAPI GetStatus() override { return status; }
    HRESULT WINAPI SetStatus(HRESULT hr) override { status = hr; return S_OK; }
    HRESULT WINAPI GetObject(tt::IUnknown **o) override { if (!o) return E_INVALIDARG; *o = object; if (!object) return E_POINTER; object->AddRef(); return S_OK; }
    tt::IUnknown *WINAPI GetStateNoAddRef() override { return state; }
};

struct Work { void (*fn)(void *); void *ctx; };
WINAPI DWORD work_thunk(void *p)
{
    Work *w = (Work *)p;
    w->fn(w->ctx);
    delete w;
    return 0;
}
/* An application's result derives from MFASYNCRESULT, as Windows requires: its pCallback follows the
   OVERLAPPED. Ours answer IID_TT_AsyncResult; anything else is never cast to AsyncResult. */
struct MFASYNCRESULT_ {
    void *vtbl;
    ULONG_PTR internal, internal_high;
    union { struct { DWORD offset, offset_high; } s; void *pointer; } u;
    HANDLE overlapped_event;
    IMFAsyncCallback_ *pCallback;
    HRESULT hrStatusResult;
    DWORD dwBytesTransferred;
    HANDLE hEvent;
};
IMFAsyncCallback_ *result_callback(IMFAsyncResult_ *r)
{
    AsyncResult *own = nullptr;
    if (r->QueryInterface(IID_TT_AsyncResult, (void **)&own) >= 0 && own) {
        IMFAsyncCallback_ *cb = own->callback;
        own->Release();
        return cb;
    }
    return ((MFASYNCRESULT_ *)r)->pCallback;
}
void invoke_async(IMFAsyncResult_ *r);
void invoke_result(void *p)
{
    IMFAsyncResult_ *r = (IMFAsyncResult_ *)p;
    if (IMFAsyncCallback_ *cb = result_callback(r)) cb->Invoke(r);
    r->Release();
}

ULONG WINAPI Sample::Release()
{
    if (!tracked_) return Attributes::Release();
    pthread_mutex_lock(&lock_);
    if (!tracked_result_) { pthread_mutex_unlock(&lock_); return Attributes::Release(); }
    ULONG n = Attributes::Release();   /* the result still holds a reference: the sample outlives this */
    IMFAsyncResult_ *r = nullptr;
    if (n == tracked_refs_) { r = tracked_result_; tracked_result_ = nullptr; tracked_refs_ = 0; }
    pthread_mutex_unlock(&lock_);
    if (r) invoke_async(r);   /* the work item owns the result (and so the sample) */
    return n;
}
HRESULT Sample::set_allocator(IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    tt::ScopedLock l(lock_);
    if (tracked_result_) return MF_E_NOTACCEPTING;
    if (!cb) return E_INVALIDARG;
    tracked_result_ = new AsyncResult(static_cast<IMFSample_ *>(this), cb, state);
    tracked_refs_ = 1 + (state == static_cast<tt::IUnknown *>(&tracked_iface_) || state == static_cast<tt::IUnknown *>(static_cast<IMFSample_ *>(this)));
    return S_OK;
}
HRESULT WINAPI TrackedIface::QueryInterface(const GUID &iid, void **out) { return s->QueryInterface(iid, out); }
ULONG WINAPI TrackedIface::AddRef() { return s->AddRef(); }
ULONG WINAPI TrackedIface::Release() { return s->Release(); }
HRESULT WINAPI TrackedIface::SetAllocator(IMFAsyncCallback_ *cb, tt::IUnknown *state) { return s->set_allocator(cb, state); }

/* ------------------------------------------------------------------ work queues allocated by the application
 * The standard queues (MFASYNC_CALLBACK_QUEUE_*) are the thread pool. MF_STANDARD_WORKQUEUE runs its items
 * one at a time in FIFO order, as the single thread of a Windows work queue does: a put on an idle queue
 * queues one drain job on the pool, which runs the items until the queue is empty (no thread per queue).
 * MF_WINDOW_WORKQUEUE is a thread of its own with a message loop (windows created in an item get their
 * messages); MF_MULTITHREADED_WORKQUEUE is the pool. MFLockWorkQueue/MFUnlockWorkQueue count; the last
 * unlock destroys the queue: pending items are released without a call, running ones are waited for
 * (except the caller's own), and later puts fail with MF_E_INVALID_WORKQUEUE. */
enum { WQ_STANDARD = 0, WQ_WINDOW = 1, WQ_MULTITHREADED = 2 };
struct UserQueue {
    DWORD id;
    int type;
    int locks = 1;            /* under queues_lock */
    int refs = 1;             /* the table's, each drain job's/the window thread's, each put in progress */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
    std::deque<IMFAsyncResult_ *> items;
    int running = 0;          /* items being called (a serial queue: 0 or 1) */
    bool draining = false, dead = false;
    HANDLE wake = nullptr;    /* window queues: auto-reset event */
};
pthread_mutex_t queues_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<UserQueue *> user_queues;
DWORD next_queue = 0x10000;   /* private queues have bits in MFASYNC_CALLBACK_QUEUE_PRIVATE_MASK (0xFFFF0000) */
__thread UserQueue *current_queue;   /* the queue whose item this thread runs */

struct Win32 {
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL (WINAPI *SetEvent)(HANDLE);
    BOOL (WINAPI *CloseHandle)(HANDLE);
    DWORD (WINAPI *MsgWaitForMultipleObjectsEx)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    BOOL (WINAPI *PeekMessageW)(void *, void *, UINT, UINT, UINT);
    BOOL (WINAPI *TranslateMessage)(const void *);
    LRESULT (WINAPI *DispatchMessageW)(const void *);
};
const Win32 &w32()
{
    static const Win32 w = {
        (decltype(Win32::CreateEventW))tt_builtin_lookup("kernel32", "CreateEventW"),
        (decltype(Win32::SetEvent))tt_builtin_lookup("kernel32", "SetEvent"),
        (decltype(Win32::CloseHandle))tt_builtin_lookup("kernel32", "CloseHandle"),
        (decltype(Win32::MsgWaitForMultipleObjectsEx))tt_builtin_lookup("user32", "MsgWaitForMultipleObjectsEx"),
        (decltype(Win32::PeekMessageW))tt_builtin_lookup("user32", "PeekMessageW"),
        (decltype(Win32::TranslateMessage))tt_builtin_lookup("user32", "TranslateMessage"),
        (decltype(Win32::DispatchMessageW))tt_builtin_lookup("user32", "DispatchMessageW"),
    };
    return w;
}

void unref_queue(UserQueue *q)
{
    if (__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL)) return;
    if (q->wake) w32().CloseHandle(q->wake);
    pthread_cond_destroy(&q->idle);
    delete q;
}
/* the queue with this id, referenced; nullptr if there is none */
UserQueue *find_queue(DWORD id)
{
    tt::ScopedLock l(queues_lock);
    for (UserQueue *q : user_queues)
        if (q->id == id) { __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL); return q; }
    return nullptr;
}
/* calls a taken item; the last unlock waits for running ones */
void call_item(UserQueue *q, IMFAsyncResult_ *r)
{
    UserQueue *outer = current_queue;
    current_queue = q;
    invoke_result(r);
    current_queue = outer;
    tt::ScopedLock l(q->m);
    q->running--;
    if (q->dead) pthread_cond_broadcast(&q->idle);
}
/* a multithreaded queue's item on the pool: dropped uncalled once the queue is destroyed */
struct MtItem { UserQueue *q; IMFAsyncResult_ *r; };
void run_mt(void *p)
{
    MtItem *it = (MtItem *)p;
    UserQueue *q = it->q;
    IMFAsyncResult_ *r = it->r;
    delete it;
    bool dead;
    {
        tt::ScopedLock l(q->m);
        dead = q->dead;
        if (!dead) q->running++;
    }
    if (dead) r->Release(); else call_item(q, r);
    unref_queue(q);
}
/* runs the queue's items one by one; false once the queue is empty or destroyed */
bool run_one(UserQueue *q)
{
    IMFAsyncResult_ *r;
    {
        tt::ScopedLock l(q->m);
        if (q->dead || q->items.empty()) { q->draining = false; return false; }
        r = q->items.front();
        q->items.pop_front();
        q->running++;
    }
    call_item(q, r);
    return true;
}
void drain_queue(void *p)
{
    UserQueue *q = (UserQueue *)p;
    while (run_one(q)) {}
    unref_queue(q);
}
void window_queue(void *p)
{
    UserQueue *q = (UserQueue *)p;
    const Win32 &w = w32();
    alignas(8) unsigned char msg[64];   /* MSG */
    w.PeekMessageW(msg, nullptr, 0, 0, 0);   /* the thread's message queue */
    for (;;) {
        while (run_one(q)) {}
        {
            tt::ScopedLock l(q->m);
            if (q->dead) break;
        }
        w.MsgWaitForMultipleObjectsEx(1, &q->wake, 0xFFFFFFFF, 0x04FF /* QS_ALLINPUT */, 4 /* MWMO_INPUTAVAILABLE */);
        while (w.PeekMessageW(msg, nullptr, 0, 0, 1 /* PM_REMOVE */)) { w.TranslateMessage(msg); w.DispatchMessageW(msg); }
    }
    unref_queue(q);
}

}   /* namespace */

void tt_mf_queue_work(void (*fn)(void *), void *ctx)
{
    typedef BOOL (WINAPI *quwi_t)(DWORD (WINAPI *)(void *), void *, ULONG);
    static quwi_t quwi;
    if (!quwi) quwi = (quwi_t)tt_builtin_lookup("kernel32", "QueueUserWorkItem");
    Work *w = new Work{ fn, ctx };
    if (!quwi || !quwi(work_thunk, w, 0)) { fn(ctx); delete w; }
}

/* queues a result, taking over the caller's reference on success */
static HRESULT put_result(DWORD queue, IMFAsyncResult_ *r)
{
    if (queue <= 7 || queue == 0xFFFFFFFF) { tt_mf_queue_work(invoke_result, r); return S_OK; }
    UserQueue *q = find_queue(queue);
    if (!q) return MF_E_INVALID_WORKQUEUE;
    bool start = false;
    {
        tt::ScopedLock l(q->m);
        if (q->dead) { l.unlock(); unref_queue(q); return MF_E_INVALID_WORKQUEUE; }
        if (q->type == WQ_MULTITHREADED) {   /* the pool; the job keeps the put's queue reference */
            l.unlock();
            tt_mf_queue_work(run_mt, new MtItem{ q, r });
            return S_OK;
        }
        q->items.push_back(r);
        if (q->type == WQ_STANDARD && !q->draining) { q->draining = start = true; __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL); }
    }
    if (start) tt_mf_queue_work(drain_queue, q);
    else if (q->type == WQ_WINDOW) w32().SetEvent(q->wake);
    unref_queue(q);
    return S_OK;
}
namespace {
/* MFInvokeCallback and fired timed items: the queue the callback's GetParameters names, else the standard one */
void invoke_async(IMFAsyncResult_ *r)
{
    DWORD flags = 0, queue = 1 /* MFASYNC_CALLBACK_QUEUE_STANDARD */;
    IMFAsyncCallback_ *cb = result_callback(r);
    if (!cb || cb->GetParameters(&flags, &queue) < 0) queue = 1;
    if (put_result(queue, r) < 0) put_result(1, r);   /* not a queue (any more) */
}
}

static HRESULT create_memory_buffer(DWORD max, DWORD align, IMFMediaBuffer_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    uint64_t need = (uint64_t)max + (uint64_t)align + 1;
    if (need > SIZE_MAX) return E_OUTOFMEMORY;
    uint8_t *raw = (uint8_t *)calloc(1, (size_t)need);
    if (!raw) return E_OUTOFMEMORY;
    *out = new MemoryBuffer(raw, max, align);
    return S_OK;
}
HRESULT tt_mf_create_media_type(IMFMediaType_ **out) { if (!out) return E_POINTER; *out = new MediaType; return S_OK; }
HRESULT tt_mf_create_sample(IMFSample_ **out) { if (!out) return E_POINTER; *out = new Sample; return S_OK; }
HRESULT tt_mf_create_memory_buffer(DWORD max, IMFMediaBuffer_ **out) { return create_memory_buffer(max, 15, out); }

static WINAPI HRESULT tt_MFCreateAttributes(IMFAttributes_ **out, UINT size) { (void)size; if (!out) return E_POINTER; *out = new AttributeStore; return S_OK; }
static WINAPI HRESULT tt_MFCreateMediaType(IMFMediaType_ **out) { return tt_mf_create_media_type(out); }
static WINAPI HRESULT tt_MFCreateSample(IMFSample_ **out) { return tt_mf_create_sample(out); }
static WINAPI HRESULT tt_MFCreateMemoryBuffer(DWORD max, IMFMediaBuffer_ **out) { return tt_mf_create_memory_buffer(max, out); }
static WINAPI HRESULT tt_MFCreateTrackedSample(IMFTrackedSample_ **out)
{
    if (!out) return E_POINTER;
    Sample *s = new Sample;
    s->tracked_ = true;
    *out = &s->tracked_iface_;
    return S_OK;
}
HRESULT tt_mf_create_tracked_sample(IMFSample_ **out) { if (!out) return E_POINTER; Sample *s = new Sample; s->tracked_ = true; *out = s; return S_OK; }
static WINAPI HRESULT tt_MFCreateAlignedMemoryBuffer(DWORD max, DWORD align, IMFMediaBuffer_ **out)
{
    if (!out) return E_POINTER;
    if (align & (align + 1)) return E_INVALIDARG;   /* MF_xBYTE_ALIGNMENT: 2^n - 1 */
    return create_memory_buffer(max, align < 15 ? 15 : align, out);
}
static WINAPI HRESULT tt_MFCreateAsyncResult(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = new AsyncResult(obj, cb, state);
    return S_OK;
}
static WINAPI HRESULT tt_MFInvokeCallback(IMFAsyncResult_ *result)
{
    if (!result) return E_INVALIDARG;
    if (!result_callback(result)) return E_INVALIDARG;
    result->AddRef();
    invoke_async(result);
    return S_OK;
}
static WINAPI HRESULT tt_MFPutWorkItemEx(DWORD queue, IMFAsyncResult_ *result)
{
    if (!result) return E_INVALIDARG;
    if (!result_callback(result)) return E_INVALIDARG;
    result->AddRef();
    HRESULT hr = put_result(queue, result);
    if (hr < 0) result->Release();
    return hr;
}
static WINAPI HRESULT tt_MFPutWorkItem(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!cb) return E_INVALIDARG;
    AsyncResult *r = new AsyncResult(nullptr, cb, state);
    HRESULT hr = put_result(queue, r);
    if (hr < 0) r->Release();
    return hr;
}
static WINAPI HRESULT tt_MFPutWorkItem2(DWORD queue, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state) { (void)priority; return tt_MFPutWorkItem(queue, cb, state); }
static WINAPI HRESULT tt_MFAllocateWorkQueueEx(int type, DWORD *queue)
{
    if (!queue) return E_INVALIDARG;
    if (type != WQ_WINDOW && type != WQ_MULTITHREADED) type = WQ_STANDARD;
    UserQueue *q = new UserQueue;
    q->type = type;
    if (type == WQ_WINDOW) {
        q->wake = w32().CreateEventW(nullptr, FALSE, FALSE, nullptr);
        q->refs++;   /* the thread's */
        if (!q->wake || !tt_mf_thread(window_queue, q)) { q->refs = 1; unref_queue(q); return E_OUTOFMEMORY; }
    }
    tt::ScopedLock l(queues_lock);
    for (;;) {   /* skip ids still in use after the counter wrapped */
        DWORD id = next_queue++;
        if (next_queue == 0xFFFFFFFF) next_queue = 0x10000;
        bool used = false;
        for (UserQueue *u : user_queues) if (u->id == id) { used = true; break; }
        if (!used) { q->id = id; break; }
    }
    user_queues.push_back(q);
    *queue = q->id;
    return S_OK;
}
static WINAPI HRESULT tt_MFAllocateWorkQueue(DWORD *queue) { return tt_MFAllocateWorkQueueEx(WQ_STANDARD, queue); }
static WINAPI HRESULT tt_MFLockWorkQueue(DWORD queue)
{
    if (queue <= 7) return S_OK;
    tt::ScopedLock l(queues_lock);
    for (UserQueue *q : user_queues) if (q->id == queue) { q->locks++; return S_OK; }
    return MF_E_INVALID_WORKQUEUE;
}
static WINAPI HRESULT tt_MFUnlockWorkQueue(DWORD queue)
{
    if (queue <= 7) return S_OK;
    UserQueue *q = nullptr;
    {
        tt::ScopedLock l(queues_lock);
        for (size_t i = 0; i < user_queues.size(); i++) {
            if (user_queues[i]->id != queue) continue;
            if (--user_queues[i]->locks) return S_OK;
            q = user_queues[i];
            user_queues.erase(user_queues.begin() + (long)i);
            break;
        }
    }
    if (!q) return MF_E_INVALID_WORKQUEUE;
    std::deque<IMFAsyncResult_ *> dropped;
    {
        tt::ScopedLock l(q->m);
        q->dead = true;
        dropped.swap(q->items);
        if (q->wake) w32().SetEvent(q->wake);
    }
    for (IMFAsyncResult_ *r : dropped) r->Release();
    {
        tt::ScopedLock l(q->m);
        while (q->running > (current_queue == q ? 1 : 0)) pthread_cond_wait(&q->idle, &q->m);   /* not for itself */
    }
    unref_queue(q);   /* the table's */
    return S_OK;
}
static WINAPI HRESULT tt_MFPutWorkItemEx2(DWORD queue, LONG priority, IMFAsyncResult_ *result) { (void)priority; return tt_MFPutWorkItemEx(queue, result); }

/* ------------------------------------------------------------------ scheduled, waiting and periodic items
 * Thread-pool timers and waits, kept in a list under keys so MFCancelWorkItem can stop them. A one-shot
 * item belongs to whoever takes it off the list first: its callback (which queues the result) or the
 * cancel (which drops it; a cancelled waiting item still completes, with MF_E_OPERATION_CANCELLED). */
typedef void (CDECL *MFPERIODICCALLBACK_)(tt::IUnknown *ctx);
namespace {
constexpr HRESULT MF_E_OPERATION_CANCELLED_ = (HRESULT)0xC00D36ED;
constexpr ULONGLONG KEY_SCHEDULED = 1ull << 32, KEY_WAITING = 2ull << 32, KEY_PERIODIC = 4ull << 32;
struct TimedItem {
    ULONGLONG key;
    IMFAsyncResult_ *r;      /* one-shot items */
    void *tp;                /* PTP_TIMER or PTP_WAIT */
    MFPERIODICCALLBACK_ cb;  /* periodic items */
    tt::IUnknown *ctx;
    int refs;                /* periodic items: the list's, and one per running callback (under timed_lock) */
};
pthread_mutex_t timed_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<TimedItem *> timed_items;
DWORD next_timed_key;
__thread TimedItem *periodic_running;   /* the periodic item this thread is calling: MFShutdown in it must not wait for itself */

struct Tp {
    void *(WINAPI *create_timer)(void *cb, void *ctx, void *env);
    void (WINAPI *set_timer)(void *t, const LONGLONG *due, DWORD period, DWORD window);
    void (WINAPI *wait_timer)(void *t, BOOL cancel);
    void (WINAPI *close_timer)(void *t);
    void *(WINAPI *create_wait)(void *cb, void *ctx, void *env);
    void (WINAPI *set_wait)(void *w, HANDLE h, const LONGLONG *timeout);
    void (WINAPI *wait_wait)(void *w, BOOL cancel);
    void (WINAPI *close_wait)(void *w);
};
const Tp &tp()
{
    static const Tp t = {
        (decltype(Tp::create_timer))tt_builtin_lookup("kernel32", "CreateThreadpoolTimer"),
        (decltype(Tp::set_timer))tt_builtin_lookup("kernel32", "SetThreadpoolTimer"),
        (decltype(Tp::wait_timer))tt_builtin_lookup("kernel32", "WaitForThreadpoolTimerCallbacks"),
        (decltype(Tp::close_timer))tt_builtin_lookup("kernel32", "CloseThreadpoolTimer"),
        (decltype(Tp::create_wait))tt_builtin_lookup("kernel32", "CreateThreadpoolWait"),
        (decltype(Tp::set_wait))tt_builtin_lookup("kernel32", "SetThreadpoolWait"),
        (decltype(Tp::wait_wait))tt_builtin_lookup("kernel32", "WaitForThreadpoolWaitCallbacks"),
        (decltype(Tp::close_wait))tt_builtin_lookup("kernel32", "CloseThreadpoolWait"),
    };
    return t;
}
bool take_item(TimedItem *it)
{
    tt::ScopedLock l(timed_lock);
    for (size_t i = 0; i < timed_items.size(); i++)
        if (timed_items[i] == it) { timed_items.erase(timed_items.begin() + (long)i); return true; }
    return false;
}
TimedItem *add_item(ULONGLONG kind, IMFAsyncResult_ *r, MFPERIODICCALLBACK_ cb, tt::IUnknown *ctx)
{
    TimedItem *it = new TimedItem{ 0, r, nullptr, cb, ctx, 1 };
    if (r) r->AddRef();
    if (ctx) ctx->AddRef();
    tt::ScopedLock l(timed_lock);
    it->key = kind | ++next_timed_key;
    timed_items.push_back(it);
    return it;
}
void free_item(TimedItem *it)
{
    if (it->r) it->r->Release();
    if (it->ctx) it->ctx->Release();
    delete it;
}
/* a one-shot item fired: queue its result unless a cancel took the item first */
void fire_item(TimedItem *it, bool wait)
{
    if (!take_item(it)) return;
    if (wait) tp().close_wait(it->tp); else tp().close_timer(it->tp);   /* asynchronous, safe in the callback */
    IMFAsyncResult_ *r = it->r;
    it->r = nullptr;
    invoke_async(r);
    free_item(it);
}
void release_periodic(TimedItem *it)
{
    {
        tt::ScopedLock l(timed_lock);
        if (--it->refs) return;
    }
    free_item(it);
}
WINAPI void timer_cb(void *, void *ctx, void *) { fire_item((TimedItem *)ctx, false); }
WINAPI void wait_cb(void *, void *ctx, void *, DWORD) { fire_item((TimedItem *)ctx, true); }
/* The timer's context is the key, not the item: a callback the pool still delivers after removal finds
   nothing. A found item is held for the call, so removal never waits for application code. */
WINAPI void periodic_cb(void *, void *ctx, void *)
{
    DWORD k = (DWORD)(uintptr_t)ctx;
    TimedItem *it = nullptr;
    {
        tt::ScopedLock l(timed_lock);
        for (TimedItem *t : timed_items)
            if ((t->key & KEY_PERIODIC) && (DWORD)t->key == k) { it = t; it->refs++; break; }
    }
    if (!it) return;
    periodic_running = it;
    it->cb(it->ctx);
    periodic_running = nullptr;
    release_periodic(it);
}

HRESULT schedule(IMFAsyncResult_ *r, LONGLONG timeout_ms, ULONGLONG *key)
{
    TimedItem *it = add_item(KEY_SCHEDULED, r, nullptr, nullptr);
    LONGLONG due = timeout_ms * 10000;   /* negative: relative, as Windows documents it */
    ULONGLONG k = it->key;
    it->tp = tp().create_timer((void *)timer_cb, it, nullptr);
    if (!it->tp) { take_item(it); free_item(it); return E_OUTOFMEMORY; }
    if (key) *key = k;   /* before arming: the item may be gone right after */
    tp().set_timer(it->tp, &due, 0, 0);
    return S_OK;
}
}   /* namespace */

static WINAPI HRESULT tt_MFScheduleWorkItemEx(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key)
{
    if (!result) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    return schedule(result, timeout, key);
}
static WINAPI HRESULT tt_MFScheduleWorkItem(IMFAsyncCallback_ *cb, tt::IUnknown *state, LONGLONG timeout, ULONGLONG *key)
{
    if (!cb) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    IMFAsyncResult_ *r = new AsyncResult(nullptr, cb, state);
    HRESULT hr = schedule(r, timeout, key);
    r->Release();
    return hr;
}
static WINAPI HRESULT tt_MFPutWaitingWorkItem(HANDLE event, LONG priority, IMFAsyncResult_ *result, ULONGLONG *key)
{
    (void)priority;
    if (!result || !event) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    TimedItem *it = add_item(KEY_WAITING, result, nullptr, nullptr);
    ULONGLONG k = it->key;
    it->tp = tp().create_wait((void *)wait_cb, it, nullptr);
    if (!it->tp) { take_item(it); free_item(it); return E_OUTOFMEMORY; }
    if (key) *key = k;
    tp().set_wait(it->tp, event, nullptr);
    return S_OK;
}
/* Stops an item taken off the list. One-shot items wait for their pool callback, which runs no
   application code. A periodic item does not wait for a running callback (it holds its own reference),
   except at shutdown, where none may run after MFShutdown returns unless it is the caller itself. */
static void stop_item(TimedItem *it, bool shutdown)
{
    if (it->key & KEY_WAITING) {
        tp().set_wait(it->tp, nullptr, nullptr);
        tp().wait_wait(it->tp, TRUE);
        tp().close_wait(it->tp);
        return;
    }
    tp().set_timer(it->tp, nullptr, 0, 0);
    if (!(it->key & KEY_PERIODIC) || (shutdown && periodic_running != it)) tp().wait_timer(it->tp, TRUE);
    tp().close_timer(it->tp);
}
static void drop_item(TimedItem *it)
{
    if (it->key & KEY_PERIODIC) release_periodic(it); else free_item(it);
}
static HRESULT cancel_item(bool (*match)(const TimedItem *, ULONGLONG), ULONGLONG key)
{
    TimedItem *it = nullptr;
    {
        tt::ScopedLock l(timed_lock);
        for (size_t i = 0; i < timed_items.size(); i++)
            if (match(timed_items[i], key)) { it = timed_items[i]; timed_items.erase(timed_items.begin() + (long)i); break; }
    }
    if (!it) return MF_E_NOT_FOUND;
    stop_item(it, false);
    if (it->key & KEY_WAITING) {   /* a cancelled wait still completes */
        IMFAsyncResult_ *r = it->r;
        it->r = nullptr;
        r->SetStatus(MF_E_OPERATION_CANCELLED_);
        invoke_async(r);
    }
    drop_item(it);
    return S_OK;
}
/* the last MFShutdown: pending items are dropped without a callback, as Windows and Wine do */
void tt_mf_cancel_timed_items(void)
{
    std::vector<TimedItem *> all;
    {
        tt::ScopedLock l(timed_lock);
        all.swap(timed_items);
    }
    for (TimedItem *it : all) { stop_item(it, true); drop_item(it); }
}
static WINAPI HRESULT tt_MFCancelWorkItem(ULONGLONG key)
{
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    return cancel_item([](const TimedItem *it, ULONGLONG k) { return it->key == k && !(k & KEY_PERIODIC); }, key);
}
static WINAPI HRESULT tt_MFAddPeriodicCallback(MFPERIODICCALLBACK_ cb, tt::IUnknown *ctx, DWORD *key)
{
    if (!cb) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    TimedItem *it = add_item(KEY_PERIODIC, nullptr, cb, ctx);
    DWORD k = (DWORD)it->key;
    it->tp = tp().create_timer((void *)periodic_cb, (void *)(uintptr_t)k, nullptr);
    if (!it->tp) { take_item(it); release_periodic(it); return E_OUTOFMEMORY; }
    if (key) *key = k;
    LONGLONG due = -10 * 10000;
    tp().set_timer(it->tp, &due, 10, 0);   /* MFGetTimerPeriodicity */
    return S_OK;
}
static WINAPI HRESULT tt_MFRemovePeriodicCallback(DWORD key)
{
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    return cancel_item([](const TimedItem *it, ULONGLONG k) { return (it->key & KEY_PERIODIC) && (DWORD)it->key == (DWORD)k; }, key);
}
static WINAPI HRESULT tt_MFGetTimerPeriodicity(DWORD *period) { if (!period) return E_POINTER; *period = 10; return S_OK; }

/* ================================================================== events */

namespace {
class MediaEvent final : public Attributes<MediaEvent, IMFMediaEvent_> {
public:
    MediaEventType type; GUID ext; HRESULT status;
    PROPVARIANT value = {};   /* any variant type (VT_I8 start positions, VT_R4 rates, VT_UNKNOWN objects...) */
    ~MediaEvent() { prop_clear(&value); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFMediaEvent }); }
    HRESULT WINAPI GetType(MediaEventType *t) override { if (!t) return E_POINTER; *t = type; return S_OK; }
    HRESULT WINAPI GetExtendedType(GUID *e) override { if (!e) return E_POINTER; *e = ext; return S_OK; }
    HRESULT WINAPI GetStatus(HRESULT *s) override { if (!s) return E_POINTER; *s = status; return S_OK; }
    HRESULT WINAPI GetValue(PROPVARIANT *v) override { if (!v) return E_POINTER; return prop_copy(v, &value); }
};

class EventQueue final : public tt::Com<EventQueue, IMFMediaEventQueue_> {
    pthread_mutex_t m_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c_ = PTHREAD_COND_INITIALIZER;
    std::vector<IMFMediaEvent_ *> events_;
    AsyncResult *waiting_ = nullptr;   /* a BeginGetEvent that has no event yet */
    bool shutdown_ = false;
    /* hand the first event to the pending BeginGetEvent (lock held); returns the result to invoke */
    AsyncResult *complete_locked()
    {
        if (!waiting_ || events_.empty()) return nullptr;
        AsyncResult *r = waiting_;
        waiting_ = nullptr;
        r->object = events_.front();   /* the reference moves into the result */
        events_.erase(events_.begin());
        return r;
    }
public:
    ~EventQueue() { for (auto *e : events_) e->Release(); if (waiting_) waiting_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaEventQueue }); }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override
    {
        if (!ev) return E_POINTER;
        *ev = nullptr;
        tt::ScopedLock l(m_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (waiting_) return MF_E_MULTIPLE_BEGIN;
        while (events_.empty()) {
            if (flags & 1 /* MF_EVENT_FLAG_NO_WAIT */) return MF_E_NO_EVENTS_AVAILABLE;
            pthread_cond_wait(&c_, &m_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        *ev = events_.front();
        events_.erase(events_.begin());
        return S_OK;
    }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb) return E_INVALIDARG;
        AsyncResult *r;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (waiting_) return MF_E_MULTIPLE_BEGIN;
            waiting_ = new AsyncResult(nullptr, cb, state);
            r = complete_locked();
        }
        if (r) invoke_async(r);
        return S_OK;
    }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override
    {
        if (!result || !ev) return E_POINTER;
        *ev = nullptr;
        tt::IUnknown *o = nullptr;
        if (result->GetObject(&o) < 0 || !o) return E_INVALIDARG;
        HRESULT hr = o->QueryInterface(IID_IMFMediaEvent, (void **)ev);
        o->Release();
        return hr;
    }
    HRESULT WINAPI QueueEvent(IMFMediaEvent_ *ev) override
    {
        if (!ev) return E_POINTER;
        AsyncResult *r;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            ev->AddRef();
            events_.push_back(ev);
            pthread_cond_broadcast(&c_);
            r = complete_locked();
        }
        if (r) invoke_async(r);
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
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = unk;
        return QueueEventParamVar(type, ext, status, &pv);
    }
    HRESULT WINAPI Shutdown() override
    {
        AsyncResult *r = nullptr;
        std::vector<IMFMediaEvent_ *> drop;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return S_OK;
            shutdown_ = true;
            drop.swap(events_);
            r = waiting_; waiting_ = nullptr;
            pthread_cond_broadcast(&c_);
        }
        for (auto *e : drop) e->Release();
        if (r) { r->status = MF_E_SHUTDOWN; invoke_async(r); }
        return S_OK;
    }
};
}   /* namespace */

HRESULT tt_mf_create_media_event(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    if (!out) return E_INVALIDARG;
    MediaEvent *e = new MediaEvent;
    e->type = type; e->ext = ext; e->status = status;
    if (value && value->vt && prop_copy(&e->value, value) < 0) memset(&e->value, 0, sizeof e->value);
    *out = e;
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateMediaEvent(MediaEventType type, const GUID *ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    static const GUID null = {};
    return tt_mf_create_media_event(type, ext ? *ext : null, status, value, out);
}
static WINAPI HRESULT tt_MFCreateEventQueue(IMFMediaEventQueue_ **out) { if (!out) return E_INVALIDARG; *out = new EventQueue; return S_OK; }
HRESULT tt_mf_create_event_queue(IMFMediaEventQueue_ **out) { return tt_MFCreateEventQueue(out); }
HRESULT tt_mf_create_attributes(IMFAttributes_ **out) { return tt_MFCreateAttributes(out, 0); }
HRESULT tt_mf_create_async_result(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out) { return tt_MFCreateAsyncResult(obj, cb, state, out); }
HRESULT tt_mf_invoke(IMFAsyncResult_ *r) { return tt_MFInvokeCallback(r); }

namespace {
WINAPI DWORD thread_thunk(void *p)
{
    Work *w = (Work *)p;
    w->fn(w->ctx);
    delete w;
    return 0;
}
}
bool tt_mf_thread(void (*fn)(void *), void *ctx)
{
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static ct_t ct; static ch_t ch;
    if (!ct) { ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle"); ct = (ct_t)tt_builtin_lookup("kernel32", "CreateThread"); }
    Work *w = new Work{ fn, ctx };
    HANDLE h = ct ? ct(nullptr, 0, thread_thunk, w, 0, nullptr) : nullptr;
    if (!h) { delete w; return false; }
    ch(h);
    return true;
}

/* ================================================================== collections */

namespace {
class Collection final : public tt::Com<Collection, IMFCollection_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IUnknown *> items_;
public:
    ~Collection() { for (auto *u : items_) if (u) u->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFCollection }); }
    HRESULT WINAPI GetElementCount(DWORD *n) override { if (!n) return E_POINTER; tt::ScopedLock l(lock_); *n = (DWORD)items_.size(); return S_OK; }
    HRESULT WINAPI GetElement(DWORD i, tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        tt::ScopedLock l(lock_);
        *out = nullptr;
        if (i >= items_.size()) return E_INVALIDARG;
        *out = items_[i];
        if (!*out) return E_UNEXPECTED_;
        (*out)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI AddElement(tt::IUnknown *e) override { tt::ScopedLock l(lock_); if (e) e->AddRef(); items_.push_back(e); return S_OK; }
    HRESULT WINAPI RemoveElement(DWORD i, tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        tt::ScopedLock l(lock_);
        *out = nullptr;
        if (i >= items_.size()) return E_INVALIDARG;
        *out = items_[i];   /* the reference moves to the caller */
        items_.erase(items_.begin() + i);
        return S_OK;
    }
    HRESULT WINAPI InsertElementAt(DWORD i, tt::IUnknown *e) override
    {
        tt::ScopedLock l(lock_);
        if (i > items_.size()) items_.resize(i, nullptr);   /* Windows pads the gap with empty slots */
        if (e) e->AddRef();
        items_.insert(items_.begin() + i, e);
        return S_OK;
    }
    HRESULT WINAPI RemoveAllElements() override
    {
        std::vector<tt::IUnknown *> drop;
        {
            tt::ScopedLock l(lock_);
            drop.swap(items_);
        }
        for (auto *u : drop) if (u) u->Release();
        return S_OK;
    }
};
}
HRESULT tt_mf_create_collection(IMFCollection_ **out) { if (!out) return E_POINTER; *out = new Collection; return S_OK; }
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
    if (!type || !wfx || size < sizeof(WAVEFORMATEX_) - 2) return E_INVALIDARG;
    GUID sub = media_subtype_base;
    sub.d1 = wfx->wFormatTag;
    bool ext = wfx->wFormatTag == 0xFFFE /* WAVE_FORMAT_EXTENSIBLE */;
    if (ext) { if (size < sizeof(WAVEFORMATEXTENSIBLE_)) return E_INVALIDARG; memcpy(&sub, (const BYTE *)wfx + offsetof(WAVEFORMATEXTENSIBLE_, SubFormat), sizeof sub); }
    type->DeleteAllItems();
    type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
    type->SetGUID(MF_MT_SUBTYPE, sub);
    type->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, wfx->nChannels);
    type->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, wfx->nSamplesPerSec);
    type->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, wfx->nAvgBytesPerSec);
    type->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, wfx->nBlockAlign);
    if (wfx->wBitsPerSample) type->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, wfx->wBitsPerSample);
    if (ext) {
        const WAVEFORMATEXTENSIBLE_ *x = (const WAVEFORMATEXTENSIBLE_ *)wfx;
        type->SetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, x->wValidBitsPerSample);
        type->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, x->dwChannelMask);
    } else type->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX, 1);
    if (guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float)) type->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    size_t extra = ext ? sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_) : (size >= sizeof(WAVEFORMATEX_) ? wfx->cbSize : 0);
    if (!ext && extra && size >= sizeof(WAVEFORMATEX_) + extra) type->SetBlob(MF_MT_USER_DATA, (const BYTE *)(wfx + 1), (UINT)extra);
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateWaveFormatExFromMFMediaType(IMFMediaType_ *type, WAVEFORMATEX_ **out, UINT *size, UINT flags)
{
    if (!type || !out) return E_INVALIDARG;
    *out = nullptr;
    GUID major, sub;
    if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || !guid_eq(major, MFMediaType_Audio)) return E_INVALIDARG;
    if (type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return E_INVALIDARG;
    UINT ch = 0, rate = 0, bits = 0, align = 0, bytes = 0, mask = 0, valid = 0;
    type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch);
    type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
    type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits);
    if (type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align) < 0) align = ch * bits / 8;
    if (type->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &bytes) < 0) bytes = align * rate;
    bool extensible = (flags & 1 /* MFWaveFormatExConvertFlag_ForceExtensible */) || ch > 2 || type->GetUINT32(MF_MT_AUDIO_CHANNEL_MASK, &mask) >= 0;
    if (!memcmp(&sub.d2, &media_subtype_base.d2, sizeof(GUID) - 4) && sub.d1 > 0xFFFF) extensible = true;
    UINT user = 0;
    type->GetBlobSize(MF_MT_USER_DATA, &user);
    if (!extensible && user > 0xFFFFu) return E_INVALIDARG;
    UINT n = extensible ? sizeof(WAVEFORMATEXTENSIBLE_) : (UINT)sizeof(WAVEFORMATEX_) + user;
    WAVEFORMATEX_ *w = (WAVEFORMATEX_ *)co_alloc(n);
    if (!w) return E_OUTOFMEMORY;
    memset(w, 0, n);
    w->nChannels = (WORD)ch; w->nSamplesPerSec = rate; w->nAvgBytesPerSec = bytes; w->nBlockAlign = (WORD)align; w->wBitsPerSample = (WORD)bits;
    if (extensible) {
        WAVEFORMATEXTENSIBLE_ *x = (WAVEFORMATEXTENSIBLE_ *)w;
        w->wFormatTag = 0xFFFE; w->cbSize = sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_);
        x->wValidBitsPerSample = (WORD)(type->GetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &valid) >= 0 ? valid : bits);
        if (!mask) mask = ch == 1 ? 0x4 : ch == 2 ? 0x3 : ch == 6 ? 0x3F : ch == 8 ? 0x63F : (1u << ch) - 1;
        x->dwChannelMask = mask;
        memcpy((BYTE *)w + offsetof(WAVEFORMATEXTENSIBLE_, SubFormat), &sub, sizeof sub);
    } else {
        w->wFormatTag = (WORD)sub.d1;
        w->cbSize = (WORD)user;
        if (user) type->GetBlob(MF_MT_USER_DATA, (BYTE *)(w + 1), user, nullptr);
    }
    *out = w;
    if (size) *size = n;
    return S_OK;
}

const void *WINAPI MediaType::GetFormat()
{
    tt::ScopedLock l(lock_);
    GUID major;
    void *f = nullptr;
    UINT size = 0;
    if (GetGUID(MF_MT_MAJOR_TYPE, &major) < 0) return nullptr;
    if (major == MFMediaType_Video) tt_mf_video_format(this, &f, &size);
    else if (major == MFMediaType_Audio) tt_MFCreateWaveFormatExFromMFMediaType(this, (WAVEFORMATEX_ **)&f, &size, 0);
    if (!f) return nullptr;
    if (!formats_.empty() && formats_.back().second == size && !memcmp(formats_.back().first, f, size)) {
        tt_heap_free(f);
        return formats_.back().first;
    }
    formats_.emplace_back(f, size);
    return f;
}

/* ================================================================== MFT registration */

static void reg_path(const GUID &clsid, WCHAR *out, size_t n, const char *prefix, const GUID *cat)
{
    char b[256];
    if (cat) snprintf(b, sizeof b, "%s\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", prefix,
                      cat->d1, cat->d2, cat->d3, cat->d4[0], cat->d4[1], cat->d4[2], cat->d4[3], cat->d4[4], cat->d4[5], cat->d4[6], cat->d4[7],
                      clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    else snprintf(b, sizeof b, "%s\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", prefix,
                  clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    tt_utf8_to_utf16(b, -1, out, (int)n);
}
struct MFT_REGISTER_TYPE_INFO_ { GUID guidMajorType, guidSubtype; };
static WINAPI HRESULT tt_MFTRegister(GUID clsid, GUID category, const WCHAR *name, UINT flags, UINT nin, const MFT_REGISTER_TYPE_INFO_ *in,
                                     UINT nout, const MFT_REGISTER_TYPE_INFO_ *out, IMFAttributes_ *attrs)
{
    (void)attrs;
    if ((nin && !in) || (nout && !out)) return E_INVALIDARG;
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    create_t create = (create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    set_t setv = (set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    close_t closek = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    WCHAR path[512];
    HANDLE k = nullptr;
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    if (create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) return E_FAIL;   /* HKLM, KEY_WRITE */
    static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 }, out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 },
                       flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
    if (name) setv(k, nullptr, 0, 1 /* REG_SZ */, (const BYTE *)name, (DWORD)(tt_wcslen(name) + 1) * 2);
    if (nin) setv(k, in_types, 0, 3 /* REG_BINARY */, (const BYTE *)in, nin * (DWORD)sizeof *in);
    if (nout) setv(k, out_types, 0, 3, (const BYTE *)out, nout * (DWORD)sizeof *out);
    setv(k, flagsv, 0, 4 /* REG_DWORD */, (const BYTE *)&flags, 4);
    closek(k);
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms\\Categories", &category);
    if (!create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) closek(k);
    return S_OK;
}
static WINAPI HRESULT tt_MFTUnregister(GUID clsid)
{
    typedef LONG (WINAPI *del_t)(HANDLE, const WCHAR *);
    del_t del = (del_t)tt_builtin_lookup("advapi32", "RegDeleteTreeW");
    WCHAR path[512];
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    LONG r = del ? del((HANDLE)(ULONG_PTR)0x80000002, path) : 2;
    return r == 0 ? S_OK : (HRESULT)(0x80070000 | (r & 0xFFFF));
}

/* ================================================================== the legacy IMediaBuffer (DMOs) */

namespace {
class LegacyBuffer final : public tt::Com<LegacyBuffer, IMediaBuffer_> {
    IMFMediaBuffer_ *buf_; DWORD offset_;
public:
    LegacyBuffer(IMFMediaBuffer_ *b, DWORD off) : buf_(b), offset_(off) { b->AddRef(); }
    ~LegacyBuffer() { buf_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IMFMediaBuffer) return buf_->QueryInterface(iid, out);
        return qi(iid, out, { &IID_IMediaBuffer });
    }
    HRESULT WINAPI SetLength(DWORD len) override
    {
        DWORD max = 0;
        HRESULT hr = buf_->GetMaxLength(&max);
        if (hr < 0) return hr;
        if (offset_ > max || len > max - offset_) return E_INVALIDARG;
        return buf_->SetCurrentLength(len + offset_);
    }
    HRESULT WINAPI GetMaxLength(DWORD *len) override
    {
        if (!len) return E_POINTER;
        DWORD max = 0;
        HRESULT hr = buf_->GetMaxLength(&max);
        if (hr < 0) return hr;
        *len = max > offset_ ? max - offset_ : 0;
        return S_OK;
    }
    HRESULT WINAPI GetBufferAndLength(BYTE **data, DWORD *len) override
    {
        if (!data && !len) return E_POINTER;
        BYTE *p = nullptr; DWORD imax = 0, cur = 0;
        HRESULT hr = buf_->Lock(&p, &imax, &cur);
        if (hr < 0) return hr;
        buf_->Unlock();
        if (!p && offset_) return E_INVALIDARG;
        if (data) *data = p + offset_;
        if (len) *len = cur > offset_ ? cur - offset_ : 0;
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_MFCreateLegacyMediaBufferOnMFMediaBuffer(IMFSample_ *sample, IMFMediaBuffer_ *buf, DWORD offset, IMediaBuffer_ **out)
{
    (void)sample;
    if (!buf || !out) return E_INVALIDARG;
    DWORD max = 0;
    buf->GetMaxLength(&max);
    if (offset > max) return E_INVALIDARG;
    *out = new LegacyBuffer(buf, offset);
    return S_OK;
}

namespace {
/* IMFMediaBuffer slice over [offset, offset + len) of an existing IMFMediaBuffer */
class BufferWrapper final : public tt::Com<BufferWrapper, IMFMediaBuffer_> {
    IMFMediaBuffer_ *inner_;
    DWORD offset_, max_, cur_;
public:
    BufferWrapper(IMFMediaBuffer_ *b, DWORD off, DWORD len) : inner_(b), offset_(off), max_(len), cur_(len) { b->AddRef(); }
    ~BufferWrapper() { inner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaBuffer }); }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data) return E_POINTER;
        BYTE *base = nullptr;
        DWORD imax = 0, icur = 0;
        HRESULT hr = inner_->Lock(&base, &imax, &icur);
        if (hr < 0) return hr;
        if ((!base && (offset_ || max_)) || offset_ > imax || max_ > imax - offset_) { inner_->Unlock(); return E_INVALIDARG; }
        *data = base + offset_;
        if (max) *max = max_;
        if (cur) *cur = cur_;
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { return inner_->Unlock(); }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { if (!len) return E_POINTER; *len = cur_; return S_OK; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_POINTER; *len = max_; return S_OK; }
};

constexpr uint32_t MF_ATTR_STREAM_MAGIC = 0x41464D54u;   /* "TMFA" */
constexpr DWORD MF_ATTR_SER_UNKNOWN_BYREF = 1u;
constexpr uint32_t MF_ATTR_SER_MAX_ITEMS = 65536u;
constexpr uint32_t MF_ATTR_SER_MAX_BYTES = 64u * 1024u * 1024u;

HRESULT stm_write_all(IStream_ *s, const void *buf, ULONG cb)
{
    const BYTE *p = (const BYTE *)buf;
    while (cb > 0) {
        ULONG wr = 0;
        HRESULT hr = s->Write(p, cb, &wr);
        if (hr < 0) return hr;
        if (!wr || wr > cb) return E_FAIL;
        p += wr; cb -= wr;
    }
    return S_OK;
}
HRESULT stm_read_all(IStream_ *s, void *buf, ULONG cb)
{
    BYTE *p = (BYTE *)buf;
    while (cb > 0) {
        ULONG rd = 0;
        HRESULT hr = s->Read(p, cb, &rd);
        if (hr < 0) return hr;
        if (!rd || rd > cb) return E_FAIL;
        p += rd; cb -= rd;
    }
    return S_OK;
}

typedef HRESULT (WINAPI *co_marshal_t)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *co_unmarshal_t)(IStream_ *, const GUID &, void **);
typedef HRESULT (WINAPI *co_release_marshal_t)(IStream_ *);

void release_marshaled_unk(const std::vector<BYTE> &data)
{
    if (data.size() <= 4) return;
    static const co_release_marshal_t co_rel = (co_release_marshal_t)tt_builtin_lookup("ole32", "CoReleaseMarshalData");
    if (!co_rel) return;
    IStream_ *ms = tt_create_memory_stream();
    if (!ms) return;
    if (stm_write_all(ms, data.data() + 4, (ULONG)(data.size() - 4)) >= 0) {
        ms->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
        co_rel(ms);
    }
    ms->Release();
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateMediaBufferWrapper(IMFMediaBuffer_ *buf, DWORD offset, DWORD len, IMFMediaBuffer_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!buf) return E_POINTER;
    DWORD cur = 0, max = 0;
    HRESULT hr = buf->GetCurrentLength(&cur);
    if (hr < 0) return hr;
    hr = buf->GetMaxLength(&max);
    if (hr < 0) return hr;
    DWORD bound = cur < max ? cur : max;
    if (offset > bound || len > bound - offset) return E_INVALIDARG;
    *out = new BufferWrapper(buf, offset, len);
    return S_OK;
}

static WINAPI HRESULT tt_MFSerializeAttributesToStream(IMFAttributes_ *attr, DWORD options, IStream_ *stm)
{
    if (!attr || !stm) return E_POINTER;
    if (options & ~MF_ATTR_SER_UNKNOWN_BYREF) return E_INVALIDARG;
    typedef HRESULT (WINAPI *pvc_t)(PROPVARIANT *);
    static const pvc_t pv_clear = (pvc_t)tt_builtin_lookup("ole32", "PropVariantClear");

    HRESULT hr = attr->LockStore();
    if (hr < 0) return hr;
    UINT total = 0;
    hr = attr->GetCount(&total);
    if (hr < 0) { attr->UnlockStore(); return hr; }
    if (total > MF_ATTR_SER_MAX_ITEMS) { attr->UnlockStore(); return E_FAIL; }

    struct SerItem { GUID key; uint32_t vt; std::vector<BYTE> data; tt::ComPtr<tt::IUnknown> unk; };
    std::vector<SerItem> items;
    std::vector<tt::ComPtr<tt::IUnknown>> deferred_release;
    items.reserve(total);
    for (UINT i = 0; i < total && hr >= 0; i++) {
        GUID key = {};
        PROPVARIANT pv = {};
        hr = attr->GetItemByIndex(i, &key, &pv);
        if (hr < 0) break;
        SerItem it;
        it.key = key;
        it.vt = pv.vt;
        bool keep = true;
        switch (pv.vt) {
        case VT_UI4:
            it.data.resize(4);
            memcpy(it.data.data(), &pv.ulVal, 4);
            break;
        case VT_UI8:
            it.data.resize(8);
            memcpy(it.data.data(), &pv.uhVal, 8);
            break;
        case VT_R8:
            it.data.resize(8);
            memcpy(it.data.data(), &pv.dblVal, 8);
            break;
        case VT_CLSID:
            if (!pv.puuid) { keep = false; break; }
            it.data.resize(16);
            memcpy(it.data.data(), pv.puuid, 16);
            break;
        case VT_LPWSTR: {
            const WCHAR *ws = pv.pwszVal ? pv.pwszVal : (const WCHAR *)u"";
            size_t wlen = tt_wcslen(ws);
            if (wlen >= MF_ATTR_SER_MAX_BYTES / sizeof(WCHAR)) { hr = E_INVALIDARG; keep = false; break; }
            size_t cb = (wlen + 1) * sizeof(WCHAR);
            uint32_t cb32 = (uint32_t)cb;
            it.data.resize(size_t(4) + cb);
            memcpy(it.data.data(), &cb32, 4);
            memcpy(it.data.data() + 4, ws, cb);
            break;
        }
        case VT_VECTOR | VT_UI1: {
            uint32_t cb32 = pv.blob.cbSize;
            if (cb32 > MF_ATTR_SER_MAX_BYTES || (cb32 > 0 && !pv.blob.pBlobData)) {
                hr = E_INVALIDARG; keep = false; break;
            }
            size_t cb = cb32;
            it.data.resize(size_t(4) + cb);
            memcpy(it.data.data(), &cb32, 4);
            if (cb) memcpy(it.data.data() + 4, pv.blob.pBlobData, cb);
            break;
        }
        case VT_UNKNOWN:
            /* Take ownership of punkVal so Release/CoMarshalInterface never run while holding LockStore. */
            if (pv.punkVal) {
                tt::IUnknown *u = (tt::IUnknown *)pv.punkVal;
                pv.vt = VT_EMPTY;
                pv.punkVal = nullptr;
                if (options & MF_ATTR_SER_UNKNOWN_BYREF) it.unk = tt::ComPtr<tt::IUnknown>(u);
                else { deferred_release.emplace_back(u); keep = false; }
            } else {
                keep = false;
            }
            break;
        default:
            keep = false;
            break;
        }
        pv_clear(&pv);
        if (keep) items.push_back(std::move(it));
    }
    attr->UnlockStore();
    deferred_release.clear();
    if (hr < 0) return hr;

    /* Marshal VT_UNKNOWN via standard COM marshaling (never raw pointer bytes). */
    for (auto &it : items) {
        if (it.vt != VT_UNKNOWN) continue;
        static const co_marshal_t co_marshal = (co_marshal_t)tt_builtin_lookup("ole32", "CoMarshalInterface");
        if (!co_marshal) { hr = E_FAIL; break; }
        IStream_ *ms = tt_create_memory_stream();
        if (!ms) { hr = E_OUTOFMEMORY; break; }
        hr = co_marshal(ms, IID_IUnknown, it.unk.get(), 3 /* MSHCTX_INPROC */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        if (hr >= 0) {
            uint64_t end = 0;
            hr = ms->Seek(0, 2 /* STREAM_SEEK_END */, &end);
            if (hr >= 0 && (end == 0 || end > MF_ATTR_SER_MAX_BYTES)) hr = E_FAIL;
            if (hr >= 0) {
                uint32_t cb32 = (uint32_t)end;
                it.data.resize(size_t(4) + (size_t)cb32);
                memcpy(it.data.data(), &cb32, 4);
                hr = ms->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
                if (hr >= 0) hr = stm_read_all(ms, it.data.data() + 4, cb32);
                if (hr < 0) {
                    ms->Seek(0, 0, nullptr);
                    static const co_release_marshal_t co_rel = (co_release_marshal_t)tt_builtin_lookup("ole32", "CoReleaseMarshalData");
                    if (co_rel) co_rel(ms);
                    it.data.clear();
                }
            }
        }
        ms->Release();
        if (hr < 0) break;
    }

    if (hr >= 0) {
        uint32_t hdr[2] = { MF_ATTR_STREAM_MAGIC, (uint32_t)items.size() };
        hr = stm_write_all(stm, hdr, sizeof hdr);
        for (size_t i = 0; i < items.size() && hr >= 0; i++) {
            const auto &it = items[i];
            hr = stm_write_all(stm, &it.key, sizeof(GUID));
            if (hr >= 0) hr = stm_write_all(stm, &it.vt, sizeof(it.vt));
            if (hr >= 0 && !it.data.empty()) hr = stm_write_all(stm, it.data.data(), (ULONG)it.data.size());
        }
    }
    if (hr < 0) {
        for (const auto &it : items) if (it.vt == VT_UNKNOWN && !it.data.empty()) release_marshaled_unk(it.data);
    }
    return hr;
}

static WINAPI HRESULT tt_MFDeserializeAttributesFromStream(IMFAttributes_ *attr, DWORD options, IStream_ *stm)
{
    if (!attr || !stm) return E_POINTER;
    if (options & ~MF_ATTR_SER_UNKNOWN_BYREF) return E_INVALIDARG;

    uint32_t hdr[2] = {};
    HRESULT hr = stm_read_all(stm, hdr, sizeof hdr);
    if (hr < 0) return hr;
    if (hdr[0] != MF_ATTR_STREAM_MAGIC || hdr[1] > MF_ATTR_SER_MAX_ITEMS) return E_FAIL;

    /* Read and validate the entire stream before modifying attr, so invalid/truncated input leaves attr intact. */
    struct DeserItem {
        GUID key = {};
        uint32_t vt = 0;
        UINT u32 = 0;
        ULONGLONG u64 = 0;
        double dbl = 0;
        GUID guid = {};
        std::vector<WCHAR> wstr;
        std::vector<BYTE> blob;
        tt::ComPtr<tt::IUnknown> unk;
    };
    std::vector<DeserItem> items;
    items.reserve(hdr[1]);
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
            if (cb < 2 || (cb & 1) || cb > MF_ATTR_SER_MAX_BYTES) { hr = E_FAIL; break; }
            it.wstr.resize(cb / 2);
            hr = stm_read_all(stm, it.wstr.data(), cb);
            if (hr >= 0) it.wstr.back() = 0;
            break;
        }
        case VT_VECTOR | VT_UI1: {
            uint32_t cb = 0;
            hr = stm_read_all(stm, &cb, 4);
            if (hr < 0) break;
            if (cb > MF_ATTR_SER_MAX_BYTES) { hr = E_FAIL; break; }
            it.blob.resize(cb);
            if (cb) hr = stm_read_all(stm, it.blob.data(), cb);
            break;
        }
        case VT_UNKNOWN: {
            if (!(options & MF_ATTR_SER_UNKNOWN_BYREF)) { hr = E_FAIL; break; }
            uint32_t cb = 0;
            hr = stm_read_all(stm, &cb, 4);
            if (hr < 0) break;
            if (cb == 0 || cb > MF_ATTR_SER_MAX_BYTES) { hr = E_FAIL; break; }
            std::vector<BYTE> mb(cb);
            hr = stm_read_all(stm, mb.data(), cb);
            if (hr < 0) break;
            static const co_unmarshal_t co_unmarshal = (co_unmarshal_t)tt_builtin_lookup("ole32", "CoUnmarshalInterface");
            if (!co_unmarshal) { hr = E_FAIL; break; }
            IStream_ *ms = tt_create_memory_stream();
            if (!ms) { hr = E_OUTOFMEMORY; break; }
            hr = stm_write_all(ms, mb.data(), cb);
            tt::IUnknown *u = nullptr;
            if (hr >= 0) {
                ms->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
                hr = co_unmarshal(ms, IID_IUnknown, (void **)&u);
            }
            ms->Release();
            if (hr >= 0) it.unk = tt::ComPtr<tt::IUnknown>(u);
            break;
        }
        default:
            hr = E_FAIL;
            break;
        }
        if (hr >= 0) items.push_back(std::move(it));
    }
    if (hr < 0) return hr;

    hr = attr->LockStore();
    if (hr < 0) return hr;
    attr->DeleteAllItems();
    for (const auto &it : items) {
        switch (it.vt) {
        case VT_UI4: hr = attr->SetUINT32(it.key, it.u32); break;
        case VT_UI8: hr = attr->SetUINT64(it.key, it.u64); break;
        case VT_R8: hr = attr->SetDouble(it.key, it.dbl); break;
        case VT_CLSID: hr = attr->SetGUID(it.key, it.guid); break;
        case VT_LPWSTR: hr = attr->SetString(it.key, it.wstr.data()); break;
        case VT_VECTOR | VT_UI1: hr = attr->SetBlob(it.key, it.blob.empty() ? (const BYTE *)"" : it.blob.data(), (UINT)it.blob.size()); break;
        case VT_UNKNOWN: hr = attr->SetUnknown(it.key, it.unk.get()); break;
        }
        if (hr < 0) break;
    }
    attr->UnlockStore();
    return hr;
}

/* ================================================================== propsys: PropVariantTo* */

static HRESULT pv_to_i64(const PROPVARIANT *p, LONGLONG *out, bool *unsigned_big)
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
    case VT_BOOL: *out = p->boolVal ? 1 : 0; return S_OK;
    case VT_R4: case VT_R8: {
        double d = p->vt == VT_R4 ? p->fltVal : p->dblVal;
        if (d >= 9.2233720368547758e18 || d < -9.2233720368547758e18) return (HRESULT)0x80070216;   /* HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) */
        *out = (LONGLONG)llround(d);
        return S_OK;
    }
    case VT_LPWSTR: {
        if (!p->pwszVal) return (HRESULT)0x80020005;
        char *s = tt_w2u(p->pwszVal, -1), *end = nullptr;
        long long v = strtoll(s, &end, 10);
        bool ok = end && end != s && !*end;
        free(s);
        if (!ok) return (HRESULT)0x80020005;   /* DISP_E_TYPEMISMATCH */
        *out = v;
        return S_OK;
    }
    }
    return (HRESULT)0x80020005;
}
static WINAPI HRESULT tt_PropVariantToInt64(const PROPVARIANT *p, LONGLONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    if (big) return (HRESULT)0x80070216;
    *out = v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToUInt64(const PROPVARIANT *p, ULONGLONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    if (p->vt == VT_UI8) { *out = p->uhVal; return S_OK; }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    if (v < 0) return (HRESULT)0x80070216;
    *out = (ULONGLONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToInt32(const PROPVARIANT *p, LONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    LONGLONG v;
    HRESULT hr = tt_PropVariantToInt64(p, &v);
    if (hr < 0) return hr;
    if (v < -2147483648LL || v > 2147483647LL) return (HRESULT)0x80070216;
    *out = (LONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToUInt32(const PROPVARIANT *p, ULONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    ULONGLONG v;
    HRESULT hr = tt_PropVariantToUInt64(p, &v);
    if (hr < 0) return hr;
    if (v > 0xFFFFFFFFull) return (HRESULT)0x80070216;
    *out = (ULONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToDouble(const PROPVARIANT *p, double *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    if (p->vt == VT_R8) { *out = p->dblVal; return S_OK; }
    if (p->vt == VT_R4) { *out = p->fltVal; return S_OK; }
    if (p->vt == VT_UI8) { *out = (double)p->uhVal; return S_OK; }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    *out = (double)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToBoolean(const PROPVARIANT *p, BOOL *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = FALSE;
    if (p->vt == VT_LPWSTR && p->pwszVal) {
        char *s = tt_w2u(p->pwszVal, -1);
        bool t = !strcasecmp(s, "true"), f = !strcasecmp(s, "false");
        free(s);
        if (t || f) { *out = t; return S_OK; }
    }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    *out = v != 0 || big;
    return S_OK;
}

TT_EXPORTS("mfplat", mfplat,
    TT_X(MFStartup), TT_X(MFShutdown), TT_X(MFLockPlatform), TT_X(MFUnlockPlatform), TT_X(MFCreateAttributes), TT_X(MFCreateMediaType),
    TT_X(MFCreateSample), TT_X(MFCreateTrackedSample), TT_X(MFCreateMemoryBuffer), TT_X(MFCreateAlignedMemoryBuffer), TT_X(MFCreateAsyncResult), TT_X(MFInvokeCallback),
    TT_X(MFPutWorkItem), TT_X(MFPutWorkItem2), TT_X(MFPutWorkItemEx), TT_X(MFAllocateWorkQueue), TT_X(MFAllocateWorkQueueEx),
    TT_X(MFUnlockWorkQueue), TT_X(MFLockWorkQueue), TT_X(MFPutWorkItemEx2), TT_X(MFScheduleWorkItem), TT_X(MFScheduleWorkItemEx),
    TT_X(MFPutWaitingWorkItem), TT_X(MFCancelWorkItem), TT_X(MFAddPeriodicCallback), TT_X(MFRemovePeriodicCallback), TT_X(MFGetTimerPeriodicity), TT_X(MFCreateMediaEvent), TT_X(MFCreateEventQueue),
    TT_X(MFInitMediaTypeFromWaveFormatEx), TT_X(MFCreateWaveFormatExFromMFMediaType), TT_X(MFTRegister), TT_X(MFTUnregister),
    TT_X(MFCreateLegacyMediaBufferOnMFMediaBuffer), TT_X(MFCreateMediaBufferWrapper),
    TT_X(MFSerializeAttributesToStream), TT_X(MFDeserializeAttributesFromStream), TT_X(MFCreateCollection))
TT_EXPORTS("propsys", propsys_convert,
    TT_X(PropVariantToInt64), TT_X(PropVariantToUInt64), TT_X(PropVariantToInt32), TT_X(PropVariantToUInt32), TT_X(PropVariantToDouble),
    TT_X(PropVariantToBoolean))
