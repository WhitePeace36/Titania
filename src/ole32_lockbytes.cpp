/*
 * ole32 CreateILockBytesOnHGlobal / GetHGlobalFromILockBytes: an ILockBytes whose bytes are an HGLOBAL
 * (MFC's COleDataSource, OLE containers and the structured storage on memory use it). The byte array
 * has its own size (the HGLOBAL's size at creation, then what WriteAt/SetSize make it); growth is a
 * GlobalReAlloc(GMEM_MOVEABLE), so a moveable handle keeps its value. Semantics follow Windows and Wine's
 * memlockbytes.c tests.
 */
#include "titania.h"
#include "com.h"
#include <new>

namespace {
constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001, STG_E_INVALIDPOINTER_ = (HRESULT)0x80030009,
                  STG_E_MEDIUMFULL_ = (HRESULT)0x80030070, STG_E_INVALIDFLAG_ = (HRESULT)0x800300FF;
TT_GUID(IID_ILockBytes_, 0x0000000a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct STATSTG_LB { WCHAR *pwcsName; DWORD type; uint64_t cbSize; int64_t mtime, ctime, atime; DWORD grfMode, grfLocksSupported; GUID clsid; DWORD grfStateBits, reserved; };
}
struct ILockBytes_ : tt::IUnknown {
    virtual HRESULT WINAPI ReadAt(uint64_t off, void *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI WriteAt(uint64_t off, const void *buf, ULONG n, ULONG *put) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI SetSize(uint64_t n) = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_LB *st, DWORD flags) = 0;
};
namespace {
struct HGlobalLockBytes final : ILockBytes_ {
    static constexpr uint32_t MAGIC = 0x4C4B4248;   /* 'HBKL': GetHGlobalFromILockBytes recognises its own objects */
    uint32_t magic = MAGIC;
    LONG refs = 1;
    void *hg;
    bool del;
    uint64_t size;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    HGlobalLockBytes(void *h, bool d, uint64_t n);
    ~HGlobalLockBytes() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = NULL;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_ILockBytes_) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            if (del) tt_global_free(hg);
            tt::kill_magic(magic);
            delete this;
        }
        return (ULONG)r;
    }
    /* the size change; the caller holds lock */
    HRESULT resize(uint64_t n)
    {
        if (n == size) return S_OK;
        if (n > (uint64_t)PTRDIFF_MAX - 64) return STG_E_MEDIUMFULL_;
        void *h = tt_global_realloc(hg, (size_t)n, 0x0002 /* GMEM_MOVEABLE */);
        if (!h) return STG_E_MEDIUMFULL_;
        hg = h;
        size = n;
        return S_OK;
    }
    /* reading past the end reads what there is (nothing at or after it): S_OK */
    HRESULT WINAPI ReadAt(uint64_t off, void *buf, ULONG n, ULONG *got) override
    {
        if (got) *got = 0;
        if (!buf) return STG_E_INVALIDPOINTER_;
        BYTE *tmp = nullptr;
        ULONG r = 0;
        {
            tt::ScopedLock l(lock);
            if (off >= size || !n) return S_OK;
            BYTE *p = (BYTE *)tt_global_lock(hg);
            if (!p) return STG_E_INVALIDFUNCTION_;   /* the handle was freed behind its back */
            size_t actual = 0;
            if (!tt_global_size(hg, &actual) || off >= actual) {
                tt_global_unlock(hg);
                return S_OK;
            }
            uint64_t bound = size < actual ? size : actual;
            r = (ULONG)(bound - off < n ? bound - off : n);
            if (r) {
                tmp = (BYTE *)malloc(r);
                if (!tmp) { tt_global_unlock(hg); return E_OUTOFMEMORY; }
                memcpy(tmp, p + off, r);
            }
            tt_global_unlock(hg);
        }
        if (r) {
            memcpy(buf, tmp, r);
            free(tmp);
        }
        if (got) *got = r;
        return S_OK;
    }
    /* writing past the end grows the array (the gap is zero-filled by GlobalReAlloc's growth) */
    HRESULT WINAPI WriteAt(uint64_t off, const void *buf, ULONG n, ULONG *put) override
    {
        if (put) *put = 0;
        if (!buf) return STG_E_INVALIDPOINTER_;
        if (!n) return S_OK;
        if (off + n < off) return STG_E_MEDIUMFULL_;
        BYTE *tmp = (BYTE *)malloc(n);
        if (!tmp) return E_OUTOFMEMORY;
        memcpy(tmp, buf, n);
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(lock);
            size_t actual = 0;
            if (!tt_global_size(hg, &actual)) { hr = STG_E_MEDIUMFULL_; }
            else {
                if (actual < size) size = actual;
                uint64_t gap_start = off;
                if (off + n > size) {
                    uint64_t old = size;
                    hr = resize(off + n);
                    if (hr >= 0 && off > old) gap_start = old;
                }
                if (hr >= 0) {
                    BYTE *p = (BYTE *)tt_global_lock(hg);
                    if (!p) { hr = STG_E_MEDIUMFULL_; }
                    else {
                        actual = 0;
                        if (!tt_global_size(hg, &actual) || off > actual || n > actual - off) {
                            hr = STG_E_MEDIUMFULL_;
                        } else {
                            if (gap_start < off) memset(p + gap_start, 0, (size_t)(off - gap_start));
                            memcpy(p + off, tmp, n);
                        }
                        tt_global_unlock(hg);
                    }
                }
            }
        }
        free(tmp);
        if (hr < 0) return hr;
        if (put) *put = n;
        return S_OK;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
    HRESULT WINAPI SetSize(uint64_t n) override { tt::ScopedLock l(lock); return resize(n); }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI Stat(STATSTG_LB *st, DWORD flags) override
    {
        if (!st) return STG_E_INVALIDPOINTER_;
        if (flags > 2) return STG_E_INVALIDFLAG_;   /* STATFLAG_DEFAULT 0, NONAME 1, NOOPEN 2 */
        memset(st, 0, sizeof *st);
        st->type = 3;   /* STGTY_LOCKBYTES; no name */
        uint64_t sz = 0;
        {
            tt::ScopedLock l(lock);
            sz = size;
        }
        st->cbSize = sz;
        return S_OK;
    }
};
void *own_vtable;   /* the vtable of HGlobalLockBytes, as seen in an object */
HGlobalLockBytes::HGlobalLockBytes(void *h, bool d, uint64_t n) : hg(h), del(d), size(n) { __atomic_store_n(&own_vtable, *(void **)this, __ATOMIC_RELEASE); }
}

/* hg NULL: a new moveable block of 0 bytes, always freed with the object when del says so */
static WINAPI HRESULT tt_CreateILockBytesOnHGlobal(void *hg, BOOL del, ILockBytes_ **out)
{
    if (!out) { tt_set_last_error(0); return E_INVALIDARG; }
    *out = NULL;
    size_t n = 0;
    bool own_hg = !hg;
    if (!hg) {
        hg = tt_global_alloc(0x2002 /* GMEM_MOVEABLE | GMEM_NODISCARD */, 0);
        if (!hg) return E_OUTOFMEMORY;
    }
    else if (!tt_global_size(hg, &n)) return E_INVALIDARG;
    *out = new (std::nothrow) HGlobalLockBytes(hg, del != FALSE, n);
    if (!*out) { if (own_hg) tt_global_free(hg); return E_OUTOFMEMORY; }
    return S_OK;
}
/* only Titania's own HGLOBAL ILockBytes have a handle (another implementation: E_INVALIDARG) */
static WINAPI HRESULT tt_GetHGlobalFromILockBytes(ILockBytes_ *lb, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!lb) return E_INVALIDARG;
    void *vt = NULL, *fn = NULL;
    if (!tt_peek_ptr(lb, &vt) || !vt || !tt_peek_ptr(vt, &fn) || !fn) return E_INVALIDARG;
    ILockBytes_ *q = NULL;
    if (lb->QueryInterface(IID_ILockBytes_, (void **)&q) || !q) return E_INVALIDARG;
    HRESULT hr = E_INVALIDARG;
    /* recognise our own vtable before reading the object as ours; keep q pinned until done */
    if (*(void **)q == __atomic_load_n(&own_vtable, __ATOMIC_ACQUIRE)) {
        HGlobalLockBytes *h = static_cast<HGlobalLockBytes *>(q);
        if (h->magic == HGlobalLockBytes::MAGIC) {
            void *hg = NULL;
            {
                tt::ScopedLock l(h->lock);
                hg = h->hg;
            }
            *out = hg;
            hr = S_OK;
        }
    }
    q->Release();
    return hr;
}

TT_EXPORTS("ole32", ole32_lockbytes, TT_X(CreateILockBytesOnHGlobal), TT_X(GetHGlobalFromILockBytes))
