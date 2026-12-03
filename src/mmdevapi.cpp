/*
 * mmdevapi.dll and Windows.Media.Devices.MediaDevice: the WinRT-era ways to reach a WASAPI endpoint.
 * Both sit on the public MMDevAPI interfaces of src/audio.cpp (IMMDeviceEnumerator, IMMDevice,
 * IMMNotificationClient), so nothing here knows the sound server.
 *
 *  - ActivateAudioInterfaceAsync: resolves the device interface path (MediaDevice's ids, the
 *    DEVINTERFACE_AUDIO_RENDER/CAPTURE strings for "the default device, following changes", or an
 *    endpoint id), activates the interface with IMMDevice::Activate on a thread-pool thread and calls
 *    the completion handler there (Windows: an MTA worker). Until then GetActivateResult answers
 *    E_ILLEGAL_METHOD_CALL. Process loopback (VAD\Process_Loopback) is not implemented: the result
 *    is E_NOTIMPL, no stream.
 *  - DllGetClassObject serves CLSID_MMDeviceEnumerator, the class mmdevapi.dll registers.
 *  - MediaDevice: default render/capture ids (device interface paths), the AQS selectors and the
 *    DefaultAudio{Render,Capture}DeviceChanged events, fed by an IMMNotificationClient on the
 *    notification thread of src/audio.cpp.
 */
#include "titania.h"
#include "com.h"
#include "winrt.h"
#include "winmm_int.h"
#include <string>
#include <vector>

#define E_ILLEGAL_METHOD_CALL ((HRESULT)0x8000000E)
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)

/* interfaces Titania calls on application objects: external linkage (CLAUDE.md, "Known gotchas") */
namespace tt_mmdev {
struct IActivateAudioInterfaceAsyncOperation : tt::IUnknown {
    virtual HRESULT WINAPI GetActivateResult(HRESULT *hr, tt::IUnknown **iface) = 0;
};
struct IActivateAudioInterfaceCompletionHandler : tt::IUnknown {
    virtual HRESULT WINAPI ActivateCompleted(IActivateAudioInterfaceAsyncOperation *op) = 0;
};
struct ITypedEventHandler : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *sender, tt::IInspectable *args) = 0;
};
struct IDefaultAudioDeviceChangedEventArgs : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Role(int *v) = 0;
};
struct IMediaDeviceStatics : tt::IInspectable {
    virtual HRESULT WINAPI GetAudioCaptureSelector(HSTRING *v) = 0;
    virtual HRESULT WINAPI GetAudioRenderSelector(HSTRING *v) = 0;
    virtual HRESULT WINAPI GetVideoCaptureSelector(HSTRING *v) = 0;
    virtual HRESULT WINAPI GetDefaultAudioCaptureId(int role, HSTRING *v) = 0;
    virtual HRESULT WINAPI GetDefaultAudioRenderId(int role, HSTRING *v) = 0;
    virtual HRESULT WINAPI add_DefaultAudioCaptureDeviceChanged(ITypedEventHandler *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_DefaultAudioCaptureDeviceChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_DefaultAudioRenderDeviceChanged(ITypedEventHandler *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_DefaultAudioRenderDeviceChanged(EventRegistrationToken t) = 0;
};
} // namespace tt_mmdev

namespace {
using namespace tt_mmdev;
using tt_wmm::IMMDevice_;
using tt_wmm::IMMDeviceEnumerator_;

TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IMMNotificationClient_, 0x7991EEC9, 0x7E89, 0x4D85, 0x83, 0x90, 0x6C, 0x70, 0x3C, 0xEC, 0x60, 0xC0);
TT_GUID(IID_IActivateAudioInterfaceAsyncOperation, 0x72A22D78, 0xCDE4, 0x431D, 0xB8, 0xCC, 0x84, 0x3A, 0x71, 0x19, 0x9B, 0x6D);
TT_GUID(IID_IDefaultAudioDeviceChangedEventArgs, 0x110F882F, 0x1C05, 0x4657, 0xA1, 0x8E, 0x47, 0xC9, 0xB6, 0x9F, 0x07, 0xAB);
TT_GUID(IID_IMediaDeviceStatics, 0xAA2D9A40, 0x909F, 0x4BBA, 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0);

enum { eRender = 0, eCapture = 1 };
/* the device interface classes of render and capture endpoints (DEVINTERFACE_AUDIO_RENDER/CAPTURE) */
const char16_t *const iface_class[2] = { u"{e6327cad-dcec-4949-ae8a-991e976a79d2}", u"{2eef81be-33fa-4800-9670-1cd474972c3f}" };
const char16_t path_prefix[] = u"\\\\?\\SWD#MMDEVAPI#";

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

IMMDeviceEnumerator_ *enumerator()
{
    IMMDeviceEnumerator_ *en = nullptr;
    tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    return en;
}

bool ieq(const WCHAR *a, const char16_t *b)
{
    for (; *a && *b; a++, b++) {
        WCHAR x = *a, y = (WCHAR)*b;
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return false;
    }
    return !*a && !*b;
}
bool iprefix(const WCHAR *a, const char16_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        WCHAR x = a[i], y = (WCHAR)p[i];
        if (!x) return false;
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return false;
    }
    return true;
}

/* the endpoint a device interface path names: "{DEVINTERFACE_AUDIO_RENDER}" (the default render
 * endpoint, following the user's default), "\\?\SWD#MMDEVAPI#<endpoint id>#{interface class}"
 * (MediaDevice's ids, DeviceInformation.Id) or a bare endpoint id */
HRESULT resolve(const WCHAR *path, IMMDevice_ **out)
{
    *out = nullptr;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return E_OUTOFMEMORY;
    HRESULT hr;
    if (ieq(path, iface_class[eRender]) || ieq(path, iface_class[eCapture]))
        hr = en->GetDefaultAudioEndpoint(ieq(path, iface_class[eRender]) ? eRender : eCapture, 0 /* eConsole */, out);
    else if (ieq(path, u"VAD\\Process_Loopback"))
        hr = E_NOTIMPL;   /* process loopback capture: not implemented */
    else {
        const size_t np = sizeof path_prefix / sizeof *path_prefix - 1;
        std::u16string id;
        if (iprefix(path, path_prefix, np)) {
            const WCHAR *p = path + np, *hash = p;
            while (*hash && *hash != '#') hash++;
            id.assign((const char16_t *)p, (size_t)(hash - p));
            /* the interface class must be the endpoint's: render endpoints are {0.0.0...}, capture {0.0.1...} */
            int flow = id.size() > 5 && id[5] == u'1' ? eCapture : eRender;
            if (!*hash || !ieq(hash + 1, iface_class[flow])) { en->Release(); return E_INVALIDARG; }
        } else id = (const char16_t *)path;
        hr = en->GetDevice((const WCHAR *)id.c_str(), out);
    }
    en->Release();
    return hr;
}

/* ------------------------------------------------------------------ ActivateAudioInterfaceAsync */

class AsyncOp final : public tt::Com<AsyncOp, IActivateAudioInterfaceAsyncOperation> {
public:
    std::u16string path;
    GUID iid;
    PROPVARIANT params{}, *params_p = nullptr;
    IActivateAudioInterfaceCompletionHandler *handler;
    HRESULT result = E_FAIL;
    tt::IUnknown *iface = nullptr;
    int done = 0;   /* set (release) once result and iface are final */

    AsyncOp(const WCHAR *p, const GUID &i, IActivateAudioInterfaceCompletionHandler *h) : path((const char16_t *)p), iid(i), handler(h) { h->AddRef(); }
    ~AsyncOp()
    {
        if (iface) iface->Release();
        handler->Release();   /* held until the program releases the operation, as on Windows */
        if (params.vt == VT_BLOB) free(params.blob.pBlobData);
    }
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override { return qi(i, out, { &IID_IActivateAudioInterfaceAsyncOperation, &IID_IAgileObject }); }
    HRESULT WINAPI GetActivateResult(HRESULT *hr, tt::IUnknown **out) override
    {
        if (!hr || !out) return E_POINTER;
        if (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) return E_ILLEGAL_METHOD_CALL;   /* before the completion */
        *hr = result;
        *out = iface;
        if (iface) iface->AddRef();
        return S_OK;
    }
    void run()
    {
        IMMDevice_ *dev = nullptr;
        result = resolve((const WCHAR *)path.c_str(), &dev);
        if (result == S_OK) {
            void *o = nullptr;
            result = dev->Activate(iid, 1 /* CLSCTX_INPROC_SERVER */, params_p, &o);
            iface = result == S_OK ? (tt::IUnknown *)o : nullptr;
            dev->Release();
        }
        __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
        handler->ActivateCompleted(this);
    }
};

DWORD WINAPI activate_work(void *ctx)
{
    AsyncOp *op = (AsyncOp *)ctx;
    /* Windows completes on an MTA worker: the handler sees the MTA (CoInitializeEx(STA) there fails
     * with RPC_E_CHANGED_MODE), and the pool thread is left without an apartment afterwards */
    typedef HRESULT (WINAPI *coinit_fn)(void *, DWORD);
    typedef void (WINAPI *couninit_fn)(void);
    static coinit_fn coinit = api<coinit_fn>("ole32", "CoInitializeEx");
    static couninit_fn couninit = api<couninit_fn>("ole32", "CoUninitialize");
    HRESULT ci = coinit ? coinit(nullptr, 0 /* COINIT_MULTITHREADED */) : E_FAIL;
    op->run();
    if (ci >= 0 && couninit) couninit();
    op->Release();   /* the work item's reference */
    return 0;
}

} // namespace

static WINAPI HRESULT tt_ActivateAudioInterfaceAsync(const WCHAR *path, const GUID *iid, PROPVARIANT *params,
                                                     IActivateAudioInterfaceCompletionHandler *handler,
                                                     IActivateAudioInterfaceAsyncOperation **op_out)
{
    if (op_out) *op_out = nullptr;
    if (!path || !iid || !handler || !op_out) return E_POINTER;
    AsyncOp *op = new AsyncOp(path, *iid, handler);
    if (params) {
        /* the activation runs later: keep a copy of the parameters (a blob, such as
         * AUDIOCLIENT_ACTIVATION_PARAMS, or a plain value) */
        op->params = *params;
        if (params->vt == VT_BLOB) {
            op->params.blob.pBlobData = nullptr;
            if (params->blob.cbSize) {
                if (!params->blob.pBlobData || !(op->params.blob.pBlobData = (BYTE *)malloc(params->blob.cbSize))) {
                    HRESULT hr = params->blob.pBlobData ? E_OUTOFMEMORY : E_POINTER;
                    op->params.vt = VT_EMPTY; op->Release();
                    return hr;
                }
                memcpy(op->params.blob.pBlobData, params->blob.pBlobData, params->blob.cbSize);
            }
        } else if (params->vt != VT_EMPTY && !(params->vt >= VT_I2 && params->vt <= VT_R8) && params->vt != VT_BOOL &&
                   params->vt != VT_ERROR && !(params->vt >= VT_I1 && params->vt <= VT_UINT) && params->vt != VT_HRESULT)
            op->params.vt = VT_EMPTY;   /* no pointers into the program's memory are kept (no interface takes one) */
        op->params_p = &op->params;
    }
    op->AddRef();   /* the work item's */
    typedef BOOL (WINAPI *quwi_fn)(DWORD (WINAPI *)(void *), void *, ULONG);
    if (!api<quwi_fn>("kernel32", "QueueUserWorkItem")(activate_work, op, 0)) {
        op->Release(); op->Release();
        return E_OUTOFMEMORY;
    }
    *op_out = op;
    return S_OK;
}

/* mmdevapi.dll serves MMDeviceEnumerator: always its own factory (as Windows, not a class the program
 * registered with CoRegisterClassObject) */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_mmdevapi_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_POINTER;
    if (!(*clsid == CLSID_MMDeviceEnumerator_)) return CLASS_E_CLASSNOTAVAILABLE;
    HRESULT hr = tt_com_builtin_class_object(*clsid, *iid, out);
    return hr == REGDB_E_CLASSNOTREG ? CLASS_E_CLASSNOTAVAILABLE : hr;
}
static WINAPI HRESULT tt_mmdevapi_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_mmdevapi_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("mmdevapi", mmdevapi, TT_X(ActivateAudioInterfaceAsync),
    { "DllGetClassObject", (void *)tt_mmdevapi_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_mmdevapi_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_mmdevapi_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_mmdevapi_DllRegisterServer })

/* ------------------------------------------------------------------ Windows.Media.Devices.MediaDevice */

namespace {

HRESULT class_name(const char16_t *n, HSTRING *out) { if (!out) return E_POINTER; return tt_hstring_create(n, out); }
HRESULT trust(int *t) { if (!t) return E_POINTER; *t = 0; /* BaseTrust */ return S_OK; }

/* the default endpoint's device interface path; no default endpoint: an empty string */
std::u16string interface_path(int flow, const WCHAR *id)
{
    if (!id || !*id) return std::u16string();
    return std::u16string(path_prefix) + (const char16_t *)id + u"#" + iface_class[flow];
}

HRESULT default_id(int flow, int role, HSTRING *out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (role != 0 /* Default */ && role != 1 /* Communications */) return E_INVALIDARG;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return E_OUTOFMEMORY;
    IMMDevice_ *d = nullptr;
    WCHAR *id = nullptr;
    if (en->GetDefaultAudioEndpoint(flow, role ? 2 /* eCommunications */ : 0 /* eConsole */, &d) == S_OK) { d->GetId(&id); d->Release(); }
    en->Release();
    std::u16string s = interface_path(flow, id);
    free(id);
    return s.empty() ? S_OK : tt_hstring_create(s.c_str(), out);
}

HRESULT selector(int kind, HSTRING *out)
{
    if (!out) return E_POINTER;
    static const char16_t *const cls[3] = { u"{E6327CAD-DCEC-4949-AE8A-991E976A79D2}", u"{2EEF81BE-33FA-4800-9670-1CD474972C3F}",
                                            u"{E5323777-F976-4F5B-9B55-B94699C46E44}" /* KSCATEGORY_VIDEO_CAMERA */ };
    std::u16string s = std::u16string(u"System.Devices.InterfaceClassGuid:=\"") + cls[kind] +
                       u"\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True";
    return tt_hstring_create(s.c_str(), out);
}

class ChangedArgs final : public tt::Com<ChangedArgs, IDefaultAudioDeviceChangedEventArgs> {
    int flow_, role_;
    std::u16string id_;
public:
    ChangedArgs(int flow, int role, std::u16string id) : flow_(flow), role_(role), id_(std::move(id)) {}
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override { return qi(i, out, { &IID_IInspectable, &IID_IDefaultAudioDeviceChangedEventArgs, &IID_IAgileObject }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IDefaultAudioDeviceChangedEventArgs }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return class_name(flow_ ? u"Windows.Media.Devices.DefaultAudioCaptureDeviceChangedEventArgs" : u"Windows.Media.Devices.DefaultAudioRenderDeviceChangedEventArgs", n);
    }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Id(HSTRING *v) override { if (!v) return E_POINTER; *v = nullptr; return id_.empty() ? S_OK : tt_hstring_create(id_.c_str(), v); }
    HRESULT WINAPI get_Role(int *v) override { if (!v) return E_POINTER; *v = role_; return S_OK; }
};

/* handler lists per direction; tokens are unique across both */
pthread_mutex_t ev_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::pair<int64_t, ITypedEventHandler *>> handlers[2];
int64_t next_token = 1;

/* follows the endpoints' default changes (on src/audio.cpp's notification thread, a Windows thread) */
class Listener final : public tt_wmm::IMMNotificationClient_ {
public:
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override
    {
        if (!out) return E_POINTER;
        if (i == IID_IUnknown || i == IID_IMMNotificationClient_) { *out = this; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }   /* a static object of the process */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI OnDeviceStateChanged(const WCHAR *, DWORD) override { return S_OK; }
    HRESULT WINAPI OnDeviceAdded(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI OnDeviceRemoved(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI OnDefaultDeviceChanged(int flow, int role, const WCHAR *id) override
    {
        /* AudioDeviceRole: Default follows eConsole, Communications eCommunications (eMultimedia has no
         * role of its own here: it would report the same change twice) */
        if ((flow != eRender && flow != eCapture) || role == 1 /* eMultimedia */) return S_OK;
        std::vector<ITypedEventHandler *> hs;
        {
            tt::ScopedLock l(ev_lock);
            for (auto &h : handlers[flow]) { h.second->AddRef(); hs.push_back(h.second); }
        }
        if (hs.empty()) return S_OK;
        ChangedArgs *args = new ChangedArgs(flow, role ? 1 : 0, interface_path(flow, id));
        for (ITypedEventHandler *h : hs) { h->Invoke(nullptr, args); h->Release(); }
        args->Release();
        return S_OK;
    }
    HRESULT WINAPI OnPropertyValueChanged(const WCHAR *, const PROPERTYKEY) override { return S_OK; }
} listener;

void listen_once()
{
    static bool registered = [] {
        IMMDeviceEnumerator_ *en = enumerator();   /* kept: the registration lives as long as the process */
        return en && en->RegisterEndpointNotificationCallback(&listener) == S_OK;
    }();
    (void)registered;
}

HRESULT add_handler(int flow, ITypedEventHandler *h, EventRegistrationToken *t)
{
    if (!h || !t) return E_INVALIDARG;
    listen_once();
    h->AddRef();
    tt::ScopedLock l(ev_lock);
    t->value = next_token++;
    handlers[flow].push_back({ t->value, h });
    return S_OK;
}
HRESULT remove_handler(int flow, EventRegistrationToken t)
{
    ITypedEventHandler *h = nullptr;
    {
        tt::ScopedLock l(ev_lock);
        auto &v = handlers[flow];
        for (size_t i = 0; i < v.size(); i++) if (v[i].first == t.value) { h = v[i].second; v.erase(v.begin() + (long)i); break; }
    }
    if (h) h->Release();
    return S_OK;   /* unknown tokens are ignored, as on Windows */
}

class MediaDeviceFactory final : public tt::IActivationFactory {
public:
    struct Statics final : IMediaDeviceStatics {
        MediaDeviceFactory *o_;
        explicit Statics(MediaDeviceFactory *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **out) override { return o_->QueryInterface(i, out); }
        ULONG WINAPI AddRef() override { return 2; }
        ULONG WINAPI Release() override { return 1; }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
        HRESULT WINAPI GetAudioCaptureSelector(HSTRING *v) override { return selector(1, v); }
        HRESULT WINAPI GetAudioRenderSelector(HSTRING *v) override { return selector(0, v); }
        HRESULT WINAPI GetVideoCaptureSelector(HSTRING *v) override { return selector(2, v); }
        HRESULT WINAPI GetDefaultAudioCaptureId(int role, HSTRING *v) override { return default_id(eCapture, role, v); }
        HRESULT WINAPI GetDefaultAudioRenderId(int role, HSTRING *v) override { return default_id(eRender, role, v); }
        HRESULT WINAPI add_DefaultAudioCaptureDeviceChanged(ITypedEventHandler *h, EventRegistrationToken *t) override { return add_handler(eCapture, h, t); }
        HRESULT WINAPI remove_DefaultAudioCaptureDeviceChanged(EventRegistrationToken t) override { return remove_handler(eCapture, t); }
        HRESULT WINAPI add_DefaultAudioRenderDeviceChanged(ITypedEventHandler *h, EventRegistrationToken *t) override { return add_handler(eRender, h, t); }
        HRESULT WINAPI remove_DefaultAudioRenderDeviceChanged(EventRegistrationToken t) override { return remove_handler(eRender, t); }
    } statics{ this };
    /* a static object of the process: references do not matter */
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override
    {
        if (!out) return E_POINTER;
        if (i == IID_IUnknown || i == IID_IInspectable || i == IID_IAgileObject || i == IID_IActivationFactory) *out = static_cast<tt::IActivationFactory *>(this);
        else if (i == IID_IMediaDeviceStatics) *out = static_cast<IMediaDeviceStatics *>(&statics);
        else { *out = nullptr; return E_NOINTERFACE; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IMediaDeviceStatics }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Media.Devices.MediaDevice", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (out) *out = nullptr; return E_NOTIMPL; }   /* a static class */
} media_device;

HRESULT get_media_device(const GUID &iid, void **out) { return media_device.QueryInterface(iid, out); }

} // namespace

TT_WINRT_CLASS(media_device, u"Windows.Media.Devices.MediaDevice", get_media_device)
