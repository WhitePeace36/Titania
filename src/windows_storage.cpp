/*
 * windows.storage.dll: Windows 10+ shell storage & WinRT Windows.Storage.Streams host.
 *
 * On Windows 10+, shell32.dll forwards core file/folder/PIDL/item/association/execution APIs
 * to windows.storage.dll, and WinRT callers activate Windows.Storage.Streams.* classes from it.
 * This module exposes all 82 Wine-implemented shell/storage exports (forwarding cleanly to
 * Titania's shell32/shlwapi/propsys implementations), additional Windows 10 STORAGE_* and
 * known-folder helpers, and the WinRT activation factories for
 * Windows.Storage.Streams.InMemoryRandomAccessStream and
 * Windows.Storage.Streams.RandomAccessStreamReference.
 */
#include "titania.h"
#include "com.h"
#include "winrt.h"
#include <atomic>
#include <mutex>
#include <string>
#include <new>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif
#ifndef CLASS_E_CLASSNOTAVAILABLE
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111u)
#endif

#define WS_FN(dll, name, ...) \
    using name##_t = __VA_ARGS__; \
    static void *name##_slot_; \
    name##_t const fn = ::tt::builtin_fn<name##_t>(name##_slot_, (dll), #name)

/* Named namespace for all WinRT/COM interfaces & classes (avoid GCC IPA devirt on anonymous ns) */
namespace tt_windows_storage {

TT_GUID(IID_IRandomAccessStream, 0x905a0fe1, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IRandomAccessStreamReference, 0x33ee3134, 0x1dd6, 0x4e3a, 0x80, 0x67, 0xd1, 0xc1, 0x62, 0xe8, 0x64, 0x2b);
TT_GUID(IID_IRandomAccessStreamReferenceStatics, 0x857309dc, 0x3fbf, 0x4e7d, 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64);
TT_GUID(IID_IRandomAccessStreamWithContentType, 0xcc254827, 0x4b3d, 0x438f, 0x92, 0x32, 0x10, 0xc7, 0x6b, 0xc7, 0xe0, 0x38);
TT_GUID(IID_IContentTypeProvider, 0x97d098a5, 0x3b99, 0x4de9, 0x88, 0xa5, 0xe1, 0x1d, 0x2f, 0x50, 0xc7, 0x95);
TT_GUID(IID_IAsyncInfo, 0x00000036, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClosable, 0x30d5a829, 0x7fa4, 0x4026, 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e);
TT_GUID(IID_IInputStream, 0x905a0fe2, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IOutputStream, 0x905a0fe6, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
/* IAsyncOperation<IRandomAccessStreamWithContentType *> */
TT_GUID(IID_IAsyncOp_RasWithCT, 0xc4a57c5e, 0x32b0, 0x55b3, 0xad, 0x13, 0xce, 0x1c, 0x23, 0x04, 0x1e, 0xd6);
/* AsyncOperationCompletedHandler<IRandomAccessStreamWithContentType *> */
TT_GUID(IID_IAsyncOpHandler_RasWithCT, 0x3dddecf4, 0x1d39, 0x58e8, 0x83, 0xb1, 0xdb, 0xed, 0x54, 0x1c, 0x7f, 0x35);

static HRESULT ws_get_iids(ULONG *c, GUID **iids, std::initializer_list<const GUID *> list)
{
    if (!c || !tt_mem_writable(c, sizeof(*c)) || !iids || !tt_mem_writable(iids, sizeof(*iids))) return E_POINTER;
    return tt_winrt_iids(c, iids, list);
}

struct IClosable_ : tt::IInspectable {
    virtual HRESULT WINAPI Close(void) = 0;
};

struct IInputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) = 0;
};

struct IOutputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FlushAsync(tt::IInspectable **op) = 0;
};

struct IAsyncInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(uint32_t *id) = 0;
    virtual HRESULT WINAPI get_Status(int *status) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *err) = 0;
    virtual HRESULT WINAPI Cancel(void) = 0;
    virtual HRESULT WINAPI Close(void) = 0;
};

struct IAsyncOpCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *op, int status) = 0;
};

struct IAsyncOpRasWithCT_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(tt::IInspectable **results) = 0;
};

struct IRandomAccessStream_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Size(uint64_t *value) = 0;
    virtual HRESULT WINAPI put_Size(uint64_t value) = 0;
    virtual HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **stream) = 0;
    virtual HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **stream) = 0;
    virtual HRESULT WINAPI get_Position(uint64_t *value) = 0;
    virtual HRESULT WINAPI Seek(uint64_t pos) = 0;
    virtual HRESULT WINAPI CloneStream(IRandomAccessStream_ **stream) = 0;
    virtual HRESULT WINAPI get_CanRead(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_CanWrite(uint8_t *value) = 0;
};

struct IContentTypeProvider_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ContentType(HSTRING *value) = 0;
};

struct IRandomAccessStreamWithContentType_ : tt::IInspectable {
    /* Marker interface requiring IRandomAccessStream, IContentTypeProvider, IClosable, IInputStream, IOutputStream */
};

struct IRandomAccessStreamReference_ : tt::IInspectable {
    virtual HRESULT WINAPI OpenReadAsync(IAsyncOpRasWithCT_ **operation) = 0;
};

struct IRandomAccessStreamReferenceStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateFromFile(tt::IInspectable *file, IRandomAccessStreamReference_ **ref) = 0;
    virtual HRESULT WINAPI CreateFromUri(tt::IInspectable *uri, IRandomAccessStreamReference_ **ref) = 0;
    virtual HRESULT WINAPI CreateFromStream(IRandomAccessStream_ *stream, IRandomAccessStreamReference_ **ref) = 0;
};

static std::atomic<uint32_t> g_async_id{1};

/* Delegating wrapper exposing IRandomAccessStreamWithContentType + IContentTypeProvider + IRandomAccessStream + IInputStream + IOutputStream + IClosable with unified COM identity */
struct RasWithContentTypeObj final : IRandomAccessStreamWithContentType_ {
    struct ContentTypeTearOff final : IContentTypeProvider_ {
        RasWithContentTypeObj *p;
        explicit ContentTypeTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_ContentType(HSTRING *value) override
        {
            if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
            return tt_hstring_create(p->content_type.c_str(), value);
        }
    };
    struct RasTearOff final : IRandomAccessStream_ {
        RasWithContentTypeObj *p;
        explicit RasTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_Size(uint64_t *v) override { return p->inner ? p->inner->get_Size(v) : E_FAIL; }
        HRESULT WINAPI put_Size(uint64_t v) override { return p->inner ? p->inner->put_Size(v) : E_FAIL; }
        HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) override { return p->inner ? p->inner->GetInputStreamAt(pos, s) : E_FAIL; }
        HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) override { return p->inner ? p->inner->GetOutputStreamAt(pos, s) : E_FAIL; }
        HRESULT WINAPI get_Position(uint64_t *v) override { return p->inner ? p->inner->get_Position(v) : E_FAIL; }
        HRESULT WINAPI Seek(uint64_t pos) override { return p->inner ? p->inner->Seek(pos) : E_FAIL; }
        HRESULT WINAPI CloneStream(IRandomAccessStream_ **s) override { return p->inner ? p->inner->CloneStream(s) : E_FAIL; }
        HRESULT WINAPI get_CanRead(uint8_t *v) override { return p->inner ? p->inner->get_CanRead(v) : E_FAIL; }
        HRESULT WINAPI get_CanWrite(uint8_t *v) override { return p->inner ? p->inner->get_CanWrite(v) : E_FAIL; }
    };
    struct InputTearOff final : IInputStream_ {
        RasWithContentTypeObj *p;
        explicit InputTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) override
        {
            return p->inner_in ? p->inner_in->ReadAsync(buf, count, opts, op) : E_NOINTERFACE;
        }
    };
    struct OutputTearOff final : IOutputStream_ {
        RasWithContentTypeObj *p;
        explicit OutputTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->WriteAsync(buf, op) : E_NOINTERFACE;
        }
        HRESULT WINAPI FlushAsync(tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->FlushAsync(op) : E_NOINTERFACE;
        }
    };
    struct ClosableTearOff final : IClosable_ {
        RasWithContentTypeObj *p;
        explicit ClosableTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            return p->inner_close ? p->inner_close->Close() : S_OK;
        }
    };

    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *inner = nullptr;
    IInputStream_ *inner_in = nullptr;
    IOutputStream_ *inner_out = nullptr;
    IClosable_ *inner_close = nullptr;
    std::u16string content_type;
    ContentTypeTearOff ct_iface;
    RasTearOff ras_iface;
    InputTearOff in_iface;
    OutputTearOff out_iface;
    ClosableTearOff close_iface;

    RasWithContentTypeObj(IRandomAccessStream_ *ras, std::u16string ct)
        : inner(ras), content_type(std::move(ct)),
          ct_iface(this), ras_iface(this), in_iface(this), out_iface(this), close_iface(this)
    {
        if (inner) {
            inner->AddRef();
            void *p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IInputStream, &p))) inner_in = static_cast<IInputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IOutputStream, &p))) inner_out = static_cast<IOutputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IClosable, &p))) inner_close = static_cast<IClosable_ *>(p);
        }
    }
    ~RasWithContentTypeObj()
    {
        if (inner_in) inner_in->Release();
        if (inner_out) inner_out->Release();
        if (inner_close) inner_close->Release();
        if (inner) inner->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IRandomAccessStreamWithContentType) {
            AddRef();
            *out = static_cast<IRandomAccessStreamWithContentType_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IContentTypeProvider) {
            AddRef();
            *out = static_cast<IContentTypeProvider_ *>(&ct_iface);
            return S_OK;
        }
        if (inner && iid == IID_IRandomAccessStream) {
            AddRef();
            *out = static_cast<IRandomAccessStream_ *>(&ras_iface);
            return S_OK;
        }
        if (inner_in && iid == IID_IInputStream) {
            AddRef();
            *out = static_cast<IInputStream_ *>(&in_iface);
            return S_OK;
        }
        if (inner_out && iid == IID_IOutputStream) {
            AddRef();
            *out = static_cast<IOutputStream_ *>(&out_iface);
            return S_OK;
        }
        if (inner_close && iid == IID_IClosable) {
            AddRef();
            *out = static_cast<IClosable_ *>(&close_iface);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStreamWithContentType, &IID_IRandomAccessStream,
                                      &IID_IContentTypeProvider, &IID_IInputStream, &IID_IOutputStream, &IID_IClosable });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStreamWithContentType", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
};

/* Wrapper for Windows.Storage.Streams.InMemoryRandomAccessStream reporting exact runtime class name with unified COM identity */
struct InMemoryRasObj final : IRandomAccessStream_ {
    struct InputTearOff final : IInputStream_ {
        InMemoryRasObj *p;
        explicit InputTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) override
        {
            return p->inner_in ? p->inner_in->ReadAsync(buf, count, opts, op) : E_NOINTERFACE;
        }
    };
    struct OutputTearOff final : IOutputStream_ {
        InMemoryRasObj *p;
        explicit OutputTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->WriteAsync(buf, op) : E_NOINTERFACE;
        }
        HRESULT WINAPI FlushAsync(tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->FlushAsync(op) : E_NOINTERFACE;
        }
    };
    struct ClosableTearOff final : IClosable_ {
        InMemoryRasObj *p;
        explicit ClosableTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            if (p->inner && !p->closed.load(std::memory_order_acquire)) {
                uint64_t pos = 0;
                if (SUCCEEDED(p->inner->get_Position(&pos))) p->last_pos.store(pos, std::memory_order_relaxed);
                p->closed.store(true, std::memory_order_release);
            }
            return p->inner_close ? p->inner_close->Close() : S_OK;
        }
    };

    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *inner = nullptr;
    IInputStream_ *inner_in = nullptr;
    IOutputStream_ *inner_out = nullptr;
    IClosable_ *inner_close = nullptr;
    std::atomic<bool> closed{false};
    std::atomic<uint64_t> last_pos{0};
    InputTearOff in_iface;
    OutputTearOff out_iface;
    ClosableTearOff close_iface;

    explicit InMemoryRasObj(IRandomAccessStream_ *ras)
        : inner(ras), in_iface(this), out_iface(this), close_iface(this)
    {
        if (inner) {
            inner->AddRef();
            void *p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IInputStream, &p))) inner_in = static_cast<IInputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IOutputStream, &p))) inner_out = static_cast<IOutputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(IID_IClosable, &p))) inner_close = static_cast<IClosable_ *>(p);
        }
    }
    ~InMemoryRasObj()
    {
        if (inner_in) inner_in->Release();
        if (inner_out) inner_out->Release();
        if (inner_close) inner_close->Release();
        if (inner) inner->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IRandomAccessStream) {
            AddRef();
            *out = static_cast<IRandomAccessStream_ *>(this);
            return S_OK;
        }
        if (inner_in && *piid == IID_IInputStream) { AddRef(); *out = static_cast<IInputStream_ *>(&in_iface); return S_OK; }
        if (inner_out && *piid == IID_IOutputStream) { AddRef(); *out = static_cast<IOutputStream_ *>(&out_iface); return S_OK; }
        if (inner_close && *piid == IID_IClosable) { AddRef(); *out = static_cast<IClosable_ *>(&close_iface); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStream, &IID_IInputStream, &IID_IOutputStream, &IID_IClosable });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.InMemoryRandomAccessStream", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI get_Size(uint64_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 0;
            return (HRESULT)0x80000013 /* RO_E_CLOSED */;
        }
        return inner ? inner->get_Size(v) : E_FAIL;
    }
    HRESULT WINAPI put_Size(uint64_t v) override { return inner ? inner->put_Size(v) : E_FAIL; }
    HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) override { return inner ? inner->GetInputStreamAt(pos, s) : E_FAIL; }
    HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) override { return inner ? inner->GetOutputStreamAt(pos, s) : E_FAIL; }
    HRESULT WINAPI get_Position(uint64_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = last_pos.load(std::memory_order_relaxed);
            return (HRESULT)0x80000013 /* RO_E_CLOSED */;
        }
        return inner ? inner->get_Position(v) : E_FAIL;
    }
    HRESULT WINAPI Seek(uint64_t pos) override { return inner ? inner->Seek(pos) : E_FAIL; }
    HRESULT WINAPI CloneStream(IRandomAccessStream_ **s) override { return inner ? inner->CloneStream(s) : E_FAIL; }
    HRESULT WINAPI get_CanRead(uint8_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 1;
            return S_OK;
        }
        return inner ? inner->get_CanRead(v) : E_FAIL;
    }
    HRESULT WINAPI get_CanWrite(uint8_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 1;
            return S_OK;
        }
        return inner ? inner->get_CanWrite(v) : E_FAIL;
    }
};

/* Completed IAsyncOperation<IRandomAccessStreamWithContentType *> */
struct CompletedOpenReadOp final : IAsyncOpRasWithCT_ {
    struct AsyncInfoTearOff final : IAsyncInfo_ {
        CompletedOpenReadOp *p;
        explicit AsyncInfoTearOff(CompletedOpenReadOp *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
            *id = p->id;
            return S_OK;
        }
        HRESULT WINAPI get_Status(int *status) override
        {
            if (!status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
            *status = 1; /* AsyncStatus::Completed */
            return S_OK;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *err) override
        {
            if (!err || !tt_mem_writable(err, sizeof(*err))) return E_POINTER;
            *err = S_OK;
            return S_OK;
        }
        HRESULT WINAPI Cancel() override { return S_OK; }
        HRESULT WINAPI Close() override { return S_OK; }
    };

    std::atomic<ULONG> ref{1};
    uint32_t id;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    IAsyncOpCompletedHandler_ *handler = nullptr;
    tt::IInspectable *result;
    AsyncInfoTearOff info_iface;

    explicit CompletedOpenReadOp(tt::IInspectable *res)
        : id(g_async_id.fetch_add(1)), result(res), info_iface(this)
    {
        if (result) result->AddRef();
    }
    ~CompletedOpenReadOp()
    {
        if (handler) handler->Release();
        if (result) result->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IAsyncOp_RasWithCT) {
            AddRef();
            *out = static_cast<IAsyncOpRasWithCT_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IAsyncInfo) {
            AddRef();
            *out = static_cast<IAsyncInfo_ *>(&info_iface);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IAsyncOp_RasWithCT, &IID_IAsyncInfo });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStreamWithContentType>", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *h) override
    {
        if (h && !tt_mem_readable(h, sizeof(void *))) return E_INVALIDARG;
        if (h) h->AddRef();
        bool already = false;
        {
            tt::ScopedLock lk(lock);
            if (handler) already = true;
            else handler = h;
        }
        if (already) {
            if (h) h->Release();
            return (HRESULT)0x80000018u; /* E_ILLEGAL_DELEGATE_ASSIGNMENT */
        }
        if (h) {
            AddRef();
            h->AddRef();
            h->Invoke(this, 1 /* Completed */);
            h->Release();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        IAsyncOpCompletedHandler_ *cur = nullptr;
        {
            tt::ScopedLock lk(lock);
            cur = handler;
        }
        if (cur) cur->AddRef();
        *h = cur;
        return S_OK;
    }
    HRESULT WINAPI GetResults(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = result;
        if (result) result->AddRef();
        return S_OK;
    }
};

struct RandomAccessStreamRefObj final : IRandomAccessStreamReference_ {
    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *stream;
    std::u16string content_type;

    RandomAccessStreamRefObj(IRandomAccessStream_ *s, std::u16string ct)
        : stream(s), content_type(std::move(ct))
    {
        if (stream) stream->AddRef();
    }
    ~RandomAccessStreamRefObj() { if (stream) stream->Release(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IRandomAccessStreamReference) {
            AddRef();
            *out = static_cast<IRandomAccessStreamReference_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStreamReference });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStreamReference", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI OpenReadAsync(IAsyncOpRasWithCT_ **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        if (!stream) return E_FAIL;
        IRandomAccessStream_ *cloned = nullptr;
        HRESULT hr = stream->CloneStream(&cloned);
        if (FAILED(hr) || !cloned) {
            cloned = stream;
            cloned->AddRef();
        }
        auto *wrapped = new (std::nothrow) RasWithContentTypeObj(cloned, content_type);
        cloned->Release();
        if (!wrapped) return E_OUTOFMEMORY;
        *op = new (std::nothrow) CompletedOpenReadOp(wrapped);
        wrapped->Release();
        return *op ? S_OK : E_OUTOFMEMORY;
    }
};

/* Activation factory for Windows.Storage.Streams.InMemoryRandomAccessStream */
struct InMemoryRasFactory final : tt::IActivationFactory {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IActivationFactory) {
            *out = static_cast<tt::IActivationFactory *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.InMemoryRandomAccessStream", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        auto create_hglob = (HRESULT (WINAPI *)(HANDLE, BOOL, tt::IUnknown **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
        auto create_ras = (HRESULT (WINAPI *)(tt::IUnknown *, int, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOverStream");
        if (!create_hglob || !create_ras) return E_FAIL;
        tt::IUnknown *stm = nullptr;
        HRESULT hr = create_hglob(nullptr, TRUE, &stm);
        if (FAILED(hr) || !stm) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        IRandomAccessStream_ *inner_ras = nullptr;
        hr = create_ras(stm, 0 /* BSOS_DEFAULT */, &IID_IRandomAccessStream, (void **)&inner_ras);
        stm->Release();
        if (FAILED(hr) || !inner_ras) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        *out = new (std::nothrow) InMemoryRasObj(inner_ras);
        inner_ras->Release();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

/* Activation factory + statics for Windows.Storage.Streams.RandomAccessStreamReference */
struct RasRefFactory final : tt::IActivationFactory {
    struct StaticsTearOff final : IRandomAccessStreamReferenceStatics_ {
        RasRefFactory *p;
        explicit StaticsTearOff(RasRefFactory *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI CreateFromFile(tt::IInspectable *file, IRandomAccessStreamReference_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!file) return E_INVALIDARG;
            return E_NOTIMPL;
        }
        HRESULT WINAPI CreateFromUri(tt::IInspectable *uri, IRandomAccessStreamReference_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!uri) return E_INVALIDARG;
            return E_NOTIMPL;
        }
        HRESULT WINAPI CreateFromStream(IRandomAccessStream_ *stream, IRandomAccessStreamReference_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!stream || !tt_mem_readable(stream, sizeof(void *))) return E_POINTER;
            *out = new (std::nothrow) RandomAccessStreamRefObj(stream, u"application/octet-stream");
            return *out ? S_OK : E_OUTOFMEMORY;
        }
    };

    std::atomic<ULONG> ref{1};
    StaticsTearOff statics{this};

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IActivationFactory) {
            AddRef();
            *out = static_cast<tt::IActivationFactory *>(this);
            return S_OK;
        }
        if (*piid == IID_IRandomAccessStreamReferenceStatics) {
            AddRef();
            *out = static_cast<IRandomAccessStreamReferenceStatics_ *>(&statics);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IActivationFactory, &IID_IRandomAccessStreamReferenceStatics });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStreamReference", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_NOTIMPL; /* Static-only runtime class */
    }
};

static InMemoryRasFactory g_inmem_ras_factory;

static HRESULT get_inmem_ras_factory(const GUID &iid, void **out) { return g_inmem_ras_factory.QueryInterface(iid, out); }
static HRESULT get_ras_ref_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) RasRefFactory();
    if (!f) { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

/* Bidirectional KNOWNFOLDERID <-> CSIDL map for SHKnownFolderFromCSIDL / SHKnownFolderToCSIDL */
struct KfCsidlEntry {
    int csidl;
    GUID id;
};
static const KfCsidlEntry kKfCsidlMap[] = {
    { 0x00, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } }, /* Desktop */
    { 0x10, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } }, /* DesktopDirectory */
    { 0x05, { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } } }, /* Documents */
    { 0x1A, { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } } }, /* RoamingAppData */
    { 0x1C, { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } } }, /* LocalAppData */
    { 0x23, { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } } }, /* ProgramData */
    { 0x24, { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } } }, /* Windows */
    { 0x25, { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } } }, /* System */
    { 0x26, { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } } }, /* ProgramFiles */
    { 0x27, { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } } }, /* Pictures */
    { 0x28, { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } } }, /* Profile */
    { 0x29, { 0xD65231B0, 0xB2F1, 0x4857, { 0xA4, 0xCE, 0xA8, 0xE7, 0xC6, 0xEA, 0x7D, 0x27 } } }, /* SystemX86 */
    { 0x2A, { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } } }, /* ProgramFilesX86 */
    { 0x2B, { 0xF7F1ED05, 0x9F6D, 0x47A2, { 0xAA, 0xAE, 0x29, 0xD3, 0x17, 0xC6, 0xF0, 0x66 } } }, /* ProgramFilesCommon */
    { 0x2C, { 0xDE974D24, 0xD9C6, 0x4D3E, { 0xBF, 0x91, 0xF4, 0x45, 0x51, 0x20, 0xB9, 0x17 } } }, /* ProgramFilesCommonX86 */
    { 0x0D, { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } } }, /* Music */
    { 0x0E, { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } } }, /* Videos */
    { 0x14, { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } } }, /* Fonts */
    { 0x06, { 0x1777F761, 0x68AD, 0x4D8A, { 0x87, 0xBD, 0x30, 0xB7, 0x59, 0xFA, 0x33, 0xDD } } }, /* Favorites */
    { 0x0B, { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } } }, /* StartMenu */
    { 0x02, { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } } }, /* Programs */
    { 0x07, { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } } }, /* Startup */
    { 0x19, { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } } }, /* PublicDesktop */
    { 0x2E, { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } } }, /* PublicDocuments */
};

static std::atomic<int32_t> g_scn_suspend_count{0};
static thread_local DWORD g_ws_thread_flags = 0;

} // namespace tt_windows_storage

TT_WINRT_CLASS(ws_inmem_ras, u"Windows.Storage.Streams.InMemoryRandomAccessStream", tt_windows_storage::get_inmem_ras_factory)
TT_WINRT_CLASS(ws_ras_ref, u"Windows.Storage.Streams.RandomAccessStreamReference", tt_windows_storage::get_ras_ref_factory)

/* ------------------------------------------------------------------ DLL entry points */

static WINAPI BOOL tt_ws_DllMain(HMODULE hinst, DWORD reason, void *reserved)
{
    (void)hinst; (void)reason; (void)reserved;
    return TRUE;
}

static WINAPI HRESULT tt_ws_DllCanUnloadNow(void)
{
    return S_FALSE;
}

static WINAPI HRESULT tt_ws_DllRegisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_ws_DllUnregisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_ws_DllGetClassObject(const GUID *clsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!clsid || !riid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_mem_readable(riid, sizeof(*riid)))
        return E_INVALIDARG;
    auto sh_gco = (HRESULT (WINAPI *)(const GUID *, const GUID *, void **))tt_builtin_lookup("shell32", "DllGetClassObject");
    if (sh_gco) {
        HRESULT hr = sh_gco(clsid, riid, ppv);
        if (SUCCEEDED(hr)) return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

static WINAPI HRESULT tt_ws_DllGetActivationFactory(HSTRING classid, tt::IActivationFactory **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    if (!classid) return E_INVALIDARG;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(classid, &len);
    if (!buf || !len) return CLASS_E_CLASSNOTAVAILABLE;
    std::u16string cls((const char16_t *)buf, len);
    if (cls == u"Windows.Storage.Streams.InMemoryRandomAccessStream") {
        return tt_windows_storage::get_inmem_ras_factory(IID_IActivationFactory, (void **)factory);
    }
    if (cls == u"Windows.Storage.Streams.RandomAccessStreamReference") {
        return tt_windows_storage::get_ras_ref_factory(IID_IActivationFactory, (void **)factory);
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

/* ------------------------------------------------------------------ 82 Wine-implemented forwards */

static WINAPI ULONG tt_ws_SHChangeNotifyRegister(HWND hwnd, int sources, LONG events, UINT msg, int entries, const void *shcne)
{
    WS_FN("shell32", SHChangeNotifyRegister, ULONG (WINAPI *)(HWND, int, LONG, UINT, int, const void *));
    return fn ? fn(hwnd, sources, events, msg, entries, shcne) : 0;
}
static WINAPI BOOL tt_ws_SHChangeNotifyDeregister(ULONG id)
{
    WS_FN("shell32", SHChangeNotifyDeregister, BOOL (WINAPI *)(ULONG));
    return fn ? fn(id) : FALSE;
}
static WINAPI HRESULT tt_ws_ILSaveToStream(void *pstm, const void *pidl)
{
    WS_FN("shell32", ILSaveToStream, HRESULT (WINAPI *)(void *, const void *));
    return fn ? fn(pstm, pidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHILCreateFromPath(const WCHAR *path, void **ppidl, ULONG *attrs)
{
    WS_FN("shell32", SHILCreateFromPath, HRESULT (WINAPI *)(const WCHAR *, void **, ULONG *));
    return fn ? fn(path, ppidl, attrs) : E_FAIL;
}
static WINAPI BOOL tt_ws_IsLFNDriveW(const WCHAR *root)
{
    WS_FN("shell32", IsLFNDriveW, BOOL (WINAPI *)(const WCHAR *));
    return fn ? fn(root) : FALSE;
}
static WINAPI void tt_ws_SHGetSetSettings(void *lpss, DWORD mask, BOOL bSet)
{
    WS_FN("shell32", SHGetSetSettings, void (WINAPI *)(void *, DWORD, BOOL));
    if (fn) fn(lpss, mask, bSet);
}
static WINAPI HRESULT tt_ws_SHCreateStdEnumFmtEtc(UINT cfmt, const void *afmt, void **ppenum)
{
    WS_FN("shell32", SHCreateStdEnumFmtEtc, HRESULT (WINAPI *)(UINT, const void *, void **));
    return fn ? fn(cfmt, afmt, ppenum) : E_FAIL;
}
static WINAPI BOOL tt_ws_PathYetAnotherMakeUniqueName(WCHAR *dst, const WCHAR *path, const WCHAR *short_name, const WCHAR *long_name)
{
    WS_FN("shell32", PathYetAnotherMakeUniqueName, BOOL (WINAPI *)(WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *));
    return fn ? fn(dst, path, short_name, long_name) : FALSE;
}
static WINAPI BOOL tt_ws_SHFindFiles(const void *pidlFolder, const void *pidlSaveFile)
{
    WS_FN("shell32", SHFindFiles, BOOL (WINAPI *)(const void *, const void *));
    return fn ? fn(pidlFolder, pidlSaveFile) : FALSE;
}
static WINAPI DWORD tt_ws_SHRestricted(DWORD rest)
{
    WS_FN("shell32", SHRestricted, DWORD (WINAPI *)(DWORD));
    return fn ? fn(rest) : 0;
}
static WINAPI HRESULT tt_ws_SHCLSIDFromString(const WCHAR *str, GUID *clsid)
{
    WS_FN("shell32", SHCLSIDFromString, HRESULT (WINAPI *)(const WCHAR *, GUID *));
    return fn ? fn(str, clsid) : E_FAIL;
}
static WINAPI HANDLE tt_ws_SHChangeNotification_Lock(HANDLE hChange, DWORD dwProcId, void ***pppidl, LONG *plEvent)
{
    WS_FN("shell32", SHChangeNotification_Lock, HANDLE (WINAPI *)(HANDLE, DWORD, void ***, LONG *));
    return fn ? fn(hChange, dwProcId, pppidl, plEvent) : nullptr;
}
static WINAPI BOOL tt_ws_SHChangeNotification_Unlock(HANDLE hLock)
{
    WS_FN("shell32", SHChangeNotification_Unlock, BOOL (WINAPI *)(HANDLE));
    return fn ? fn(hLock) : FALSE;
}
static WINAPI BOOL tt_ws_IsUserAnAdmin(void)
{
    WS_FN("shell32", IsUserAnAdmin, BOOL (WINAPI *)(void));
    return fn ? fn() : FALSE;
}
static WINAPI UINT tt_ws_DragQueryFileW(HANDLE hDrop, UINT iFile, WCHAR *lpszFile, UINT cch)
{
    WS_FN("shell32", DragQueryFileW, UINT (WINAPI *)(HANDLE, UINT, WCHAR *, UINT));
    return fn ? fn(hDrop, iFile, lpszFile, cch) : 0;
}
static WINAPI void *tt_ws_ILAppendID(void *pidl, const void *pmkid, BOOL fAppend)
{
    WS_FN("shell32", ILAppendID, void *(WINAPI *)(void *, const void *, BOOL));
    return fn ? fn(pidl, pmkid, fAppend) : nullptr;
}
static WINAPI void *tt_ws_ILClone(const void *pidl)
{
    WS_FN("shell32", ILClone, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void *tt_ws_ILCloneFirst(const void *pidl)
{
    WS_FN("shell32", ILCloneFirst, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void *tt_ws_ILCombine(const void *pidl1, const void *pidl2)
{
    WS_FN("shell32", ILCombine, void *(WINAPI *)(const void *, const void *));
    return fn ? fn(pidl1, pidl2) : nullptr;
}
static WINAPI void *tt_ws_ILFindChild(const void *pidlParent, const void *pidlChild)
{
    WS_FN("shell32", ILFindChild, void *(WINAPI *)(const void *, const void *));
    return fn ? fn(pidlParent, pidlChild) : nullptr;
}
static WINAPI void *tt_ws_ILFindLastID(const void *pidl)
{
    WS_FN("shell32", ILFindLastID, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void tt_ws_ILFree(void *pidl)
{
    WS_FN("shell32", ILFree, void (WINAPI *)(void *));
    if (fn) fn(pidl);
}
static WINAPI void *tt_ws_ILGetNext(const void *pidl)
{
    WS_FN("shell32", ILGetNext, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI UINT tt_ws_ILGetSize(const void *pidl)
{
    WS_FN("shell32", ILGetSize, UINT (WINAPI *)(const void *));
    return fn ? fn(pidl) : 0;
}
static WINAPI BOOL tt_ws_ILIsEqual(const void *pidl1, const void *pidl2)
{
    WS_FN("shell32", ILIsEqual, BOOL (WINAPI *)(const void *, const void *));
    return fn ? fn(pidl1, pidl2) : FALSE;
}
static WINAPI BOOL tt_ws_ILIsParent(const void *pidl1, const void *pidl2, BOOL fImmediate)
{
    WS_FN("shell32", ILIsParent, BOOL (WINAPI *)(const void *, const void *, BOOL));
    return fn ? fn(pidl1, pidl2, fImmediate) : FALSE;
}
static WINAPI BOOL tt_ws_ILRemoveLastID(void *pidl)
{
    WS_FN("shell32", ILRemoveLastID, BOOL (WINAPI *)(void *));
    return fn ? fn(pidl) : FALSE;
}
static WINAPI int tt_ws_PathCleanupSpec(const WCHAR *pszDir, WCHAR *pszSpec)
{
    WS_FN("shell32", PathCleanupSpec, int (WINAPI *)(const WCHAR *, WCHAR *));
    return fn ? fn(pszDir, pszSpec) : 0;
}
static WINAPI BOOL tt_ws_PathIsExe(const WCHAR *szfile)
{
    WS_FN("shell32", PathIsExe, BOOL (WINAPI *)(const WCHAR *));
    return fn ? fn(szfile) : FALSE;
}
static WINAPI BOOL tt_ws_PathMakeUniqueName(WCHAR *pszUniqueName, UINT cchMax, const WCHAR *pszTemplate, const WCHAR *pszLongPlate, const WCHAR *pszDir)
{
    WS_FN("shell32", PathMakeUniqueName, BOOL (WINAPI *)(WCHAR *, UINT, const WCHAR *, const WCHAR *, const WCHAR *));
    return fn ? fn(pszUniqueName, cchMax, pszTemplate, pszLongPlate, pszDir) : FALSE;
}
static WINAPI HRESULT tt_ws_SHAssocEnumHandlers(const WCHAR *pszExtra, DWORD afFilter, void **ppEnumHandler)
{
    WS_FN("shell32", SHAssocEnumHandlers, HRESULT (WINAPI *)(const WCHAR *, DWORD, void **));
    return fn ? fn(pszExtra, afFilter, ppEnumHandler) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHAssocEnumHandlersForProtocolByApplication(const WCHAR *protocol, const GUID *riid, void **enumHandlers)
{
    WS_FN("shell32", SHAssocEnumHandlersForProtocolByApplication, HRESULT (WINAPI *)(const WCHAR *, const GUID *, void **));
    return fn ? fn(protocol, riid, enumHandlers) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToFolderIDListParent(void *psfRoot, const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    WS_FN("shell32", SHBindToFolderIDListParent, HRESULT (WINAPI *)(void *, const void *, const GUID *, void **, const void **));
    return fn ? fn(psfRoot, pidl, riid, ppv, ppidlLast) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToObject(void *psf, const void *pidl, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHBindToObject, HRESULT (WINAPI *)(void *, const void *, void *, const GUID *, void **));
    return fn ? fn(psf, pidl, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToParent(const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    WS_FN("shell32", SHBindToParent, HRESULT (WINAPI *)(const void *, const GUID *, void **, const void **));
    return fn ? fn(pidl, riid, ppv, ppidlLast) : E_FAIL;
}
static WINAPI void tt_ws_SHChangeNotify(LONG wEventId, UINT uFlags, const void *dwItem1, const void *dwItem2)
{
    WS_FN("shell32", SHChangeNotify, void (WINAPI *)(LONG, UINT, const void *, const void *));
    if (fn) fn(wEventId, uFlags, dwItem1, dwItem2);
}
static WINAPI HRESULT tt_ws_SHCreateAssociationRegistration(const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateAssociationRegistration, HRESULT (WINAPI *)(const GUID *, void **));
    return fn ? fn(riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateDataObject(const void *pidlFolder, UINT cidl, const void *const *apidl, void *pdtInner, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateDataObject, HRESULT (WINAPI *)(const void *, UINT, const void *const *, void *, const GUID *, void **));
    return fn ? fn(pidlFolder, cidl, apidl, pdtInner, riid, ppv) : E_FAIL;
}
static WINAPI int tt_ws_SHCreateDirectory(HWND hwnd, const WCHAR *pszPath)
{
    WS_FN("shell32", SHCreateDirectory, int (WINAPI *)(HWND, const WCHAR *));
    return fn ? fn(hwnd, pszPath) : ERROR_INVALID_PARAMETER;
}
static WINAPI int tt_ws_SHCreateDirectoryExA(HWND hwnd, const char *pszPath, const void *psa)
{
    WS_FN("shell32", SHCreateDirectoryExA, int (WINAPI *)(HWND, const char *, const void *));
    return fn ? fn(hwnd, pszPath, psa) : ERROR_INVALID_PARAMETER;
}
static WINAPI int tt_ws_SHCreateDirectoryExW(HWND hwnd, const WCHAR *pszPath, const void *psa)
{
    WS_FN("shell32", SHCreateDirectoryExW, int (WINAPI *)(HWND, const WCHAR *, const void *));
    return fn ? fn(hwnd, pszPath, psa) : ERROR_INVALID_PARAMETER;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromIDList(const void *pidl, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromIDList, HRESULT (WINAPI *)(const void *, const GUID *, void **));
    return fn ? fn(pidl, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromParsingName(const WCHAR *pszPath, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromParsingName, HRESULT (WINAPI *)(const WCHAR *, void *, const GUID *, void **));
    return fn ? fn(pszPath, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromRelativeName(void *psiParent, const WCHAR *pszName, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromRelativeName, HRESULT (WINAPI *)(void *, const WCHAR *, void *, const GUID *, void **));
    return fn ? fn(psiParent, pszName, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemInKnownFolder(const GUID *kfid, DWORD dwKFFlags, const WCHAR *pszItem, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemInKnownFolder, HRESULT (WINAPI *)(const GUID *, DWORD, const WCHAR *, const GUID *, void **));
    return fn ? fn(kfid, dwKFFlags, pszItem, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemWithParent(const void *pidlParent, void *psfParent, const void *pidl, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemWithParent, HRESULT (WINAPI *)(const void *, void *, const void *, const GUID *, void **));
    return fn ? fn(pidlParent, psfParent, pidl, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArray(const void *pidlParent, void *psf, UINT cidl, const void *const *ppidl, void **ppsiItemArray)
{
    WS_FN("shell32", SHCreateShellItemArray, HRESULT (WINAPI *)(const void *, void *, UINT, const void *const *, void **));
    return fn ? fn(pidlParent, psf, cidl, ppidl, ppsiItemArray) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromDataObject(void *pdo, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateShellItemArrayFromDataObject, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(pdo, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromIDLists(UINT cidl, const void *const *rgpidl, void **ppsiItemArray)
{
    WS_FN("shell32", SHCreateShellItemArrayFromIDLists, HRESULT (WINAPI *)(UINT, const void *const *, void **));
    return fn ? fn(cidl, rgpidl, ppsiItemArray) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromShellItem(void *psi, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateShellItemArrayFromShellItem, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(psi, riid, ppv) : E_FAIL;
}
static WINAPI void tt_ws_SHFlushSFCache(void)
{
    WS_FN("shell32", SHFlushSFCache, void (WINAPI *)(void));
    if (fn) fn();
}
static WINAPI HRESULT tt_ws_SHGetDesktopFolder(void **ppshf)
{
    WS_FN("shell32", SHGetDesktopFolder, HRESULT (WINAPI *)(void **));
    return fn ? fn(ppshf) : E_FAIL;
}
static WINAPI DWORD_PTR tt_ws_SHGetFileInfoW(const WCHAR *pszPath, DWORD dwFileAttributes, void *psfi, UINT cbFileInfo, UINT uFlags)
{
    WS_FN("shell32", SHGetFileInfoW, DWORD_PTR (WINAPI *)(const WCHAR *, DWORD, void *, UINT, UINT));
    return fn ? fn(pszPath, dwFileAttributes, psfi, cbFileInfo, uFlags) : 0;
}
static WINAPI HRESULT tt_ws_SHGetFolderLocation(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, void **ppidl)
{
    WS_FN("shell32", SHGetFolderLocation, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, void **));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, char *pszPath)
{
    WS_FN("shell32", SHGetFolderPathA, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, char *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathAndSubDirA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, const char *pszSubDir, char *pszPath)
{
    WS_FN("shell32", SHGetFolderPathAndSubDirA, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, const char *, char *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathAndSubDirW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, const WCHAR *pszSubDir, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetFolderPathAndSubDirW, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, const WCHAR *, WCHAR *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathEx(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR *pszPath, DWORD cchPath)
{
    WS_FN("shell32", SHGetFolderPathEx, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR *, DWORD));
    return fn ? fn(rfid, dwFlags, hToken, pszPath, cchPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetFolderPathW, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, WCHAR *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetIDListFromObject(void *punk, void **ppidl)
{
    WS_FN("shell32", SHGetIDListFromObject, HRESULT (WINAPI *)(void *, void **));
    return fn ? fn(punk, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetInstanceExplorer(void **ppunk)
{
    WS_FN("shell32", SHGetInstanceExplorer, HRESULT (WINAPI *)(void **));
    return fn ? fn(ppunk) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetItemFromObject(void *punk, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHGetItemFromObject, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(punk, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderIDList(const GUID *rfid, DWORD dwFlags, HANDLE hToken, void **ppidl)
{
    WS_FN("shell32", SHGetKnownFolderIDList, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, void **));
    return fn ? fn(rfid, dwFlags, hToken, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderItem(const GUID *rfid, DWORD dwFlags, HANDLE hToken, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHGetKnownFolderItem, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, const GUID *, void **));
    return fn ? fn(rfid, dwFlags, hToken, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderPath(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR **ppszPath)
{
    WS_FN("shell32", SHGetKnownFolderPath, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **));
    return fn ? fn(rfid, dwFlags, hToken, ppszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetNameFromIDList(const void *pidl, DWORD sigdnName, WCHAR **ppszName)
{
    WS_FN("shell32", SHGetNameFromIDList, HRESULT (WINAPI *)(const void *, DWORD, WCHAR **));
    return fn ? fn(pidl, sigdnName, ppszName) : E_FAIL;
}
static WINAPI BOOL tt_ws_SHGetPathFromIDListEx(const void *pidl, WCHAR *pszPath, DWORD cchPath, DWORD uOpts)
{
    WS_FN("shell32", SHGetPathFromIDListEx, BOOL (WINAPI *)(const void *, WCHAR *, DWORD, DWORD));
    return fn ? fn(pidl, pszPath, cchPath, uOpts) : FALSE;
}
static WINAPI BOOL tt_ws_SHGetPathFromIDListW(const void *pidl, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetPathFromIDListW, BOOL (WINAPI *)(const void *, WCHAR *));
    return fn ? fn(pidl, pszPath) : FALSE;
}
static WINAPI HRESULT tt_ws_SHGetSpecialFolderLocation(HWND hwnd, int csidl, void **ppidl)
{
    WS_FN("shell32", SHGetSpecialFolderLocation, HRESULT (WINAPI *)(HWND, int, void **));
    return fn ? fn(hwnd, csidl, ppidl) : E_FAIL;
}
static WINAPI BOOL tt_ws_SHGetSpecialFolderPathA(HWND hwnd, char *pszPath, int csidl, BOOL fCreate)
{
    WS_FN("shell32", SHGetSpecialFolderPathA, BOOL (WINAPI *)(HWND, char *, int, BOOL));
    return fn ? fn(hwnd, pszPath, csidl, fCreate) : FALSE;
}
static WINAPI BOOL tt_ws_SHGetSpecialFolderPathW(HWND hwnd, WCHAR *pszPath, int csidl, BOOL fCreate)
{
    WS_FN("shell32", SHGetSpecialFolderPathW, BOOL (WINAPI *)(HWND, WCHAR *, int, BOOL));
    return fn ? fn(hwnd, pszPath, csidl, fCreate) : FALSE;
}
static WINAPI HRESULT tt_ws_SHGetStockIconInfo(UINT siid, UINT uFlags, void *psii)
{
    WS_FN("shell32", SHGetStockIconInfo, HRESULT (WINAPI *)(UINT, UINT, void *));
    return fn ? fn(siid, uFlags, psii) : E_FAIL;
}
static WINAPI int tt_ws_SHHandleUpdateImage(const void *pidlExtra)
{
    WS_FN("shell32", SHHandleUpdateImage, int (WINAPI *)(const void *));
    return fn ? fn(pidlExtra) : -1;
}
static WINAPI HRESULT tt_ws_SHOpenFolderAndSelectItems(const void *pidlFolder, UINT cidl, const void *const *apidl, DWORD dwFlags)
{
    WS_FN("shell32", SHOpenFolderAndSelectItems, HRESULT (WINAPI *)(const void *, UINT, const void *const *, DWORD));
    return fn ? fn(pidlFolder, cidl, apidl, dwFlags) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHParseDisplayName(const WCHAR *pszName, void *pbc, void **ppidl, ULONG sfgaoIn, ULONG *psfgaoOut)
{
    WS_FN("shell32", SHParseDisplayName, HRESULT (WINAPI *)(const WCHAR *, void *, void **, ULONG, ULONG *));
    return fn ? fn(pszName, pbc, ppidl, sfgaoIn, psfgaoOut) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetLocalizedName(const WCHAR *pszPath, const WCHAR *pszResModule, int idsRes)
{
    WS_FN("shell32", SHSetLocalizedName, HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, int));
    return fn ? fn(pszPath, pszResModule, idsRes) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetTemporaryPropertyForItem(void *psi, const void *propkey, const void *propvar)
{
    WS_FN("shell32", SHSetTemporaryPropertyForItem, HRESULT (WINAPI *)(void *, const void *, const void *));
    return fn ? fn(psi, propkey, propvar) : E_FAIL;
}
static WINAPI void tt_ws_SHUpdateImageA(const char *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    WS_FN("shell32", SHUpdateImageA, void (WINAPI *)(const char *, int, UINT, int));
    if (fn) fn(pszHashItem, iIndex, uFlags, iImageIndex);
}
static WINAPI void tt_ws_SHUpdateImageW(const WCHAR *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    WS_FN("shell32", SHUpdateImageW, void (WINAPI *)(const WCHAR *, int, UINT, int));
    if (fn) fn(pszHashItem, iIndex, uFlags, iImageIndex);
}
static WINAPI HINSTANCE tt_ws_ShellExecuteA(HWND hwnd, const char *op, const char *file, const char *params, const char *dir, int show)
{
    WS_FN("shell32", ShellExecuteA, HINSTANCE (WINAPI *)(HWND, const char *, const char *, const char *, const char *, int));
    return fn ? fn(hwnd, op, file, params, dir, show) : (HINSTANCE)(uintptr_t)2;
}
static WINAPI BOOL tt_ws_ShellExecuteExW(void *pExecInfo)
{
    WS_FN("shell32", ShellExecuteExW, BOOL (WINAPI *)(void *));
    return fn ? fn(pExecInfo) : FALSE;
}
static WINAPI HINSTANCE tt_ws_ShellExecuteW(HWND hwnd, const WCHAR *op, const WCHAR *file, const WCHAR *params, const WCHAR *dir, int show)
{
    WS_FN("shell32", ShellExecuteW, HINSTANCE (WINAPI *)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int));
    return fn ? fn(hwnd, op, file, params, dir, show) : (HINSTANCE)(uintptr_t)2;
}

/* ------------------------------------------------------------------ Additional Windows 10 storage exports */

static WINAPI HRESULT tt_ws_SHKnownFolderFromCSIDL(int csidl, GUID *rfid)
{
    if (!rfid || !tt_mem_writable(rfid, sizeof(*rfid))) return E_POINTER;
    int id = csidl & 0xFF;
    for (const auto &e : tt_windows_storage::kKfCsidlMap) {
        if (e.csidl == id) { *rfid = e.id; return S_OK; }
    }
    memset(rfid, 0, sizeof(*rfid));
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_ws_SHKnownFolderToCSIDL(const GUID *rfid, int *csidl)
{
    if (!csidl || !tt_mem_writable(csidl, sizeof(*csidl))) return E_POINTER;
    *csidl = -1;
    if (!rfid || !tt_mem_readable(rfid, sizeof(*rfid))) return E_INVALIDARG;
    for (const auto &e : tt_windows_storage::kKfCsidlMap) {
        if (e.id == *rfid) { *csidl = e.csidl; return S_OK; }
    }
    return E_INVALIDARG;
}

static WINAPI BOOL tt_ws_SHTestTokenMembership(HANDLE hToken, ULONG ulRID)
{
    (void)hToken;
    /* DOMAIN_ALIAS_RID_ADMINS (544) -> tt_elevated; DOMAIN_ALIAS_RID_USERS (545) -> TRUE */
    if (ulRID == 544) return tt_ws_IsUserAnAdmin();
    if (ulRID == 545) return TRUE;
    return FALSE;
}

static WINAPI HRESULT tt_ws_GetFindDataForPath(const WCHAR *pszPath, void *pfd)
{
    size_t len = 0;
    if (!pszPath || !tt_safe_wcsnlen(pszPath, 32768, &len) || len == 0 || len == 32768) return E_INVALIDARG;
    if (!pfd || !tt_mem_writable(pfd, 592 /* sizeof(WIN32_FIND_DATAW) */)) return E_POINTER;
    auto ff = (HANDLE (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "FindFirstFileW");
    auto fc = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindClose");
    if (!ff || !fc) return E_FAIL;
    std::u16string path_copy((const char16_t *)pszPath, len);
    HANDLE h = ff((const WCHAR *)path_copy.c_str(), pfd);
    if (h == (HANDLE)(intptr_t)-1) {
        DWORD err = tt_get_last_error();
        return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
    }
    fc(h);
    return S_OK;
}

static WINAPI HRESULT tt_ws_CreateVolatilePropertyStore(const GUID *riid, void **ppv)
{
    WS_FN("propsys", PSCreateMemoryPropertyStore, HRESULT (WINAPI *)(const GUID *, void **));
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return fn ? fn(riid, ppv) : E_FAIL;
}

static WINAPI HRESULT tt_ws_SHBindToFolderIDListParentEx(void *psfRoot, const void *pidl, void *ppbc, const GUID *riid, void **ppv, const void **ppidlLast)
{
    (void)ppbc;
    return tt_ws_SHBindToFolderIDListParent(psfRoot, pidl, riid, ppv, ppidlLast);
}

static WINAPI HRESULT tt_ws_SHChangeNotifySuspendResume(BOOL bSuspend, const void *pidl, BOOL bRecursive, DWORD dwReserved)
{
    (void)bRecursive; (void)dwReserved;
    if (pidl && !tt_mem_readable(pidl, sizeof(WORD))) return E_INVALIDARG;
    if (bSuspend) {
        tt_windows_storage::g_scn_suspend_count.fetch_add(1, std::memory_order_relaxed);
    } else {
        int32_t cur = tt_windows_storage::g_scn_suspend_count.load(std::memory_order_relaxed);
        while (cur > 0 && !tt_windows_storage::g_scn_suspend_count.compare_exchange_weak(cur, cur - 1, std::memory_order_relaxed)) {}
    }
    return S_OK;
}

static WINAPI DWORD tt_ws_GetThreadFlags(DWORD mask)
{
    return tt_windows_storage::g_ws_thread_flags & mask;
}

static WINAPI void tt_ws_SetThreadFlags(DWORD mask, DWORD values)
{
    tt_windows_storage::g_ws_thread_flags = (tt_windows_storage::g_ws_thread_flags & ~mask) | (values & mask);
}

static WINAPI void tt_ws_STORAGE_SHAddToRecentDocs(UINT uFlags, const void *pv)
{
    WS_FN("shell32", SHAddToRecentDocs, void (WINAPI *)(UINT, const void *));
    if (fn) fn(uFlags, pv);
}

static WINAPI int tt_ws_STORAGE_SHFileOperationW(void *lpFileOp)
{
    WS_FN("shell32", SHFileOperationW, int (WINAPI *)(void *));
    return fn ? fn(lpFileOp) : ERROR_INVALID_PARAMETER;
}

static WINAPI int tt_ws_STORAGE_SHFileOperationA(void *lpFileOp)
{
    WS_FN("shell32", SHFileOperationA, int (WINAPI *)(void *));
    return fn ? fn(lpFileOp) : ERROR_INVALID_PARAMETER;
}

static WINAPI void tt_ws_STORAGE_SHFreeNameMappings(HANDLE hNameMappings)
{
    WS_FN("shell32", SHFreeNameMappings, void (WINAPI *)(HANDLE));
    if (fn) fn(hNameMappings);
}

static WINAPI DWORD tt_ws_STORAGE_SHPathPrepareForWriteA(HWND hwnd, void *punk, const char *path, DWORD flags)
{
    WS_FN("shell32", SHPathPrepareForWriteA, DWORD (WINAPI *)(HWND, void *, const char *, DWORD));
    return fn ? fn(hwnd, punk, path, flags) : E_FAIL;
}

static WINAPI DWORD tt_ws_STORAGE_SHPathPrepareForWriteW(HWND hwnd, void *punk, const WCHAR *path, DWORD flags)
{
    WS_FN("shell32", SHPathPrepareForWriteW, DWORD (WINAPI *)(HWND, void *, const WCHAR *, DWORD));
    return fn ? fn(hwnd, punk, path, flags) : E_FAIL;
}

static WINAPI HRESULT tt_ws_ILLoadFromStreamEx(void *pstm, void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_POINTER;
    *ppidl = nullptr;
    if (!pstm) return E_INVALIDARG;
    {
        WS_FN("shell32", ILLoadFromStreamEx, HRESULT (WINAPI *)(void *, void **));
        if (fn) return fn(pstm, ppidl);
    }
    {
        WS_FN("shell32", ILLoadFromStream, HRESULT (WINAPI *)(void *, void **));
        return fn ? fn(pstm, ppidl) : E_FAIL;
    }
}

TT_EXPORTS("windows.storage", windows_storage,
    { "DllMain",                                   (void *)tt_ws_DllMain },
    { "DllCanUnloadNow",                           (void *)tt_ws_DllCanUnloadNow },
    { "DllGetActivationFactory",                   (void *)tt_ws_DllGetActivationFactory },
    { "DllGetClassObject",                         (void *)tt_ws_DllGetClassObject },
    { "DllRegisterServer",                         (void *)tt_ws_DllRegisterServer },
    { "DllUnregisterServer",                       (void *)tt_ws_DllUnregisterServer },
    /* 82 Wine-implemented exports */
    { "SHChangeNotifyRegister",                    (void *)tt_ws_SHChangeNotifyRegister },
    { "SHChangeNotifyDeregister",                  (void *)tt_ws_SHChangeNotifyDeregister },
    { "ILSaveToStream",                            (void *)tt_ws_ILSaveToStream },
    { "SHILCreateFromPath",                        (void *)tt_ws_SHILCreateFromPath },
    { "IsLFNDriveW",                               (void *)tt_ws_IsLFNDriveW },
    { "SHGetSetSettings",                          (void *)tt_ws_SHGetSetSettings },
    { "SHCreateStdEnumFmtEtc",                     (void *)tt_ws_SHCreateStdEnumFmtEtc },
    { "PathYetAnotherMakeUniqueName",              (void *)tt_ws_PathYetAnotherMakeUniqueName },
    { "SHFindFiles",                               (void *)tt_ws_SHFindFiles },
    { "SHRestricted",                              (void *)tt_ws_SHRestricted },
    { "SHCLSIDFromString",                         (void *)tt_ws_SHCLSIDFromString },
    { "SHChangeNotification_Lock",                 (void *)tt_ws_SHChangeNotification_Lock },
    { "SHChangeNotification_Unlock",               (void *)tt_ws_SHChangeNotification_Unlock },
    { "IsUserAnAdmin",                             (void *)tt_ws_IsUserAnAdmin },
    { "DragQueryFileW",                            (void *)tt_ws_DragQueryFileW },
    { "ILAppendID",                                (void *)tt_ws_ILAppendID },
    { "ILClone",                                   (void *)tt_ws_ILClone },
    { "ILCloneFirst",                              (void *)tt_ws_ILCloneFirst },
    { "ILCombine",                                 (void *)tt_ws_ILCombine },
    { "ILFindChild",                               (void *)tt_ws_ILFindChild },
    { "ILFindLastID",                              (void *)tt_ws_ILFindLastID },
    { "ILFree",                                    (void *)tt_ws_ILFree },
    { "ILGetNext",                                 (void *)tt_ws_ILGetNext },
    { "ILGetSize",                                 (void *)tt_ws_ILGetSize },
    { "ILIsEqual",                                 (void *)tt_ws_ILIsEqual },
    { "ILIsParent",                                (void *)tt_ws_ILIsParent },
    { "ILRemoveLastID",                            (void *)tt_ws_ILRemoveLastID },
    { "PathCleanupSpec",                           (void *)tt_ws_PathCleanupSpec },
    { "PathIsExe",                                 (void *)tt_ws_PathIsExe },
    { "PathMakeUniqueName",                        (void *)tt_ws_PathMakeUniqueName },
    { "SHAssocEnumHandlers",                       (void *)tt_ws_SHAssocEnumHandlers },
    { "SHAssocEnumHandlersForProtocolByApplication", (void *)tt_ws_SHAssocEnumHandlersForProtocolByApplication },
    { "SHBindToFolderIDListParent",                (void *)tt_ws_SHBindToFolderIDListParent },
    { "SHBindToObject",                            (void *)tt_ws_SHBindToObject },
    { "SHBindToParent",                            (void *)tt_ws_SHBindToParent },
    { "SHChangeNotify",                            (void *)tt_ws_SHChangeNotify },
    { "SHCreateAssociationRegistration",           (void *)tt_ws_SHCreateAssociationRegistration },
    { "SHCreateDataObject",                        (void *)tt_ws_SHCreateDataObject },
    { "SHCreateDirectory",                         (void *)tt_ws_SHCreateDirectory },
    { "SHCreateDirectoryExA",                      (void *)tt_ws_SHCreateDirectoryExA },
    { "SHCreateDirectoryExW",                      (void *)tt_ws_SHCreateDirectoryExW },
    { "SHCreateItemFromIDList",                    (void *)tt_ws_SHCreateItemFromIDList },
    { "SHCreateItemFromParsingName",               (void *)tt_ws_SHCreateItemFromParsingName },
    { "SHCreateItemFromRelativeName",              (void *)tt_ws_SHCreateItemFromRelativeName },
    { "SHCreateItemInKnownFolder",                 (void *)tt_ws_SHCreateItemInKnownFolder },
    { "SHCreateItemWithParent",                    (void *)tt_ws_SHCreateItemWithParent },
    { "SHCreateShellItemArray",                    (void *)tt_ws_SHCreateShellItemArray },
    { "SHCreateShellItemArrayFromDataObject",      (void *)tt_ws_SHCreateShellItemArrayFromDataObject },
    { "SHCreateShellItemArrayFromIDLists",         (void *)tt_ws_SHCreateShellItemArrayFromIDLists },
    { "SHCreateShellItemArrayFromShellItem",       (void *)tt_ws_SHCreateShellItemArrayFromShellItem },
    { "SHFlushSFCache",                            (void *)tt_ws_SHFlushSFCache },
    { "SHGetDesktopFolder",                        (void *)tt_ws_SHGetDesktopFolder },
    { "SHGetFileInfoW",                            (void *)tt_ws_SHGetFileInfoW },
    { "SHGetFolderLocation",                       (void *)tt_ws_SHGetFolderLocation },
    { "SHGetFolderPathA",                          (void *)tt_ws_SHGetFolderPathA },
    { "SHGetFolderPathAndSubDirA",                 (void *)tt_ws_SHGetFolderPathAndSubDirA },
    { "SHGetFolderPathAndSubDirW",                 (void *)tt_ws_SHGetFolderPathAndSubDirW },
    { "SHGetFolderPathEx",                         (void *)tt_ws_SHGetFolderPathEx },
    { "SHGetFolderPathW",                          (void *)tt_ws_SHGetFolderPathW },
    { "SHGetIDListFromObject",                     (void *)tt_ws_SHGetIDListFromObject },
    { "SHGetInstanceExplorer",                     (void *)tt_ws_SHGetInstanceExplorer },
    { "SHGetItemFromObject",                       (void *)tt_ws_SHGetItemFromObject },
    { "SHGetKnownFolderIDList",                    (void *)tt_ws_SHGetKnownFolderIDList },
    { "SHGetKnownFolderItem",                      (void *)tt_ws_SHGetKnownFolderItem },
    { "SHGetKnownFolderPath",                      (void *)tt_ws_SHGetKnownFolderPath },
    { "SHGetNameFromIDList",                       (void *)tt_ws_SHGetNameFromIDList },
    { "SHGetPathFromIDListEx",                     (void *)tt_ws_SHGetPathFromIDListEx },
    { "SHGetPathFromIDListW",                      (void *)tt_ws_SHGetPathFromIDListW },
    { "SHGetSpecialFolderLocation",                (void *)tt_ws_SHGetSpecialFolderLocation },
    { "SHGetSpecialFolderPathA",                   (void *)tt_ws_SHGetSpecialFolderPathA },
    { "SHGetSpecialFolderPathW",                   (void *)tt_ws_SHGetSpecialFolderPathW },
    { "SHGetStockIconInfo",                        (void *)tt_ws_SHGetStockIconInfo },
    { "SHHandleUpdateImage",                       (void *)tt_ws_SHHandleUpdateImage },
    { "SHOpenFolderAndSelectItems",                (void *)tt_ws_SHOpenFolderAndSelectItems },
    { "SHParseDisplayName",                        (void *)tt_ws_SHParseDisplayName },
    { "SHSetLocalizedName",                        (void *)tt_ws_SHSetLocalizedName },
    { "SHSetTemporaryPropertyForItem",             (void *)tt_ws_SHSetTemporaryPropertyForItem },
    { "SHUpdateImageA",                            (void *)tt_ws_SHUpdateImageA },
    { "SHUpdateImageW",                            (void *)tt_ws_SHUpdateImageW },
    { "ShellExecuteA",                             (void *)tt_ws_ShellExecuteA },
    { "ShellExecuteExW",                           (void *)tt_ws_ShellExecuteExW },
    { "ShellExecuteW",                             (void *)tt_ws_ShellExecuteW },
    /* Additional Windows 10 storage exports */
    { "SHKnownFolderFromCSIDL",                    (void *)tt_ws_SHKnownFolderFromCSIDL },
    { "SHKnownFolderToCSIDL",                      (void *)tt_ws_SHKnownFolderToCSIDL },
    { "SHTestTokenMembership",                     (void *)tt_ws_SHTestTokenMembership },
    { "GetFindDataForPath",                        (void *)tt_ws_GetFindDataForPath },
    { "CreateVolatilePropertyStore",               (void *)tt_ws_CreateVolatilePropertyStore },
    { "CreateExtrinsicPropertyStore",              (void *)tt_ws_CreateVolatilePropertyStore },
    { "SHBindToFolderIDListParentEx",              (void *)tt_ws_SHBindToFolderIDListParentEx },
    { "SHCreateItemWithParentAndChildId",          (void *)tt_ws_SHCreateItemWithParent },
    { "SHChangeNotifySuspendResume",               (void *)tt_ws_SHChangeNotifySuspendResume },
    { "SHGetKnownFolderIDList_Internal",           (void *)tt_ws_SHGetKnownFolderIDList },
    { "GetThreadFlags",                            (void *)tt_ws_GetThreadFlags },
    { "SetThreadFlags",                            (void *)tt_ws_SetThreadFlags },
    { "ILLoadFromStreamEx",                        (void *)tt_ws_ILLoadFromStreamEx },
    { "STORAGE_SHAddToRecentDocs",                 (void *)tt_ws_STORAGE_SHAddToRecentDocs },
    { "STORAGE_SHCreateDirectory",                 (void *)tt_ws_SHCreateDirectory },
    { "STORAGE_SHCreateDirectoryExA",              (void *)tt_ws_SHCreateDirectoryExA },
    { "STORAGE_SHCreateDirectoryExWWorker",        (void *)tt_ws_SHCreateDirectoryExW },
    { "STORAGE_SHCreateShellItemArray",            (void *)tt_ws_SHCreateShellItemArray },
    { "STORAGE_SHCreateShellItemArrayFromDataObject", (void *)tt_ws_SHCreateShellItemArrayFromDataObject },
    { "STORAGE_SHCreateShellItemArrayFromIDLists", (void *)tt_ws_SHCreateShellItemArrayFromIDLists },
    { "STORAGE_SHCreateShellItemArrayFromShellItem", (void *)tt_ws_SHCreateShellItemArrayFromShellItem },
    { "STORAGE_SHFileOperation",                   (void *)tt_ws_STORAGE_SHFileOperationW },
    { "STORAGE_SHFileOperationA",                  (void *)tt_ws_STORAGE_SHFileOperationA },
    { "STORAGE_SHFreeNameMappings",                (void *)tt_ws_STORAGE_SHFreeNameMappings },
    { "STORAGE_SHGetDesktopFolderWorker",          (void *)tt_ws_SHGetDesktopFolder },
    { "STORAGE_SHOpenFolderAndSelectItems",        (void *)tt_ws_SHOpenFolderAndSelectItems },
    { "STORAGE_SHPathPrepareForWriteA",            (void *)tt_ws_STORAGE_SHPathPrepareForWriteA },
    { "STORAGE_SHPathPrepareForWriteW",            (void *)tt_ws_STORAGE_SHPathPrepareForWriteW })
