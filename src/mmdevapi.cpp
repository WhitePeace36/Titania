/*
 * mmdevapi.dll and Windows.Media.Devices.MediaDevice: the WinRT-era ways to reach a WASAPI endpoint.
 * Both sit on the public MMDevAPI interfaces of src/audio.cpp (IMMDeviceEnumerator, IMMDevice,
 * IMMNotificationClient), so nothing here knows the sound server.
 *
 *  - ActivateAudioInterfaceAsync: resolves the device interface path (MediaDevice's ids, the
 *    DEVINTERFACE_AUDIO_RENDER/CAPTURE strings for "the default device, following changes", or an
 *    endpoint id), activates the interface with IMMDevice::Activate on a thread-pool thread and calls
 *    the completion handler there (Windows: an MTA worker). Until then GetActivateResult answers
 *    E_ILLEGAL_METHOD_CALL. Process loopback (VAD\Process_Loopback) validates AUDIOCLIENT_ACTIVATION_PARAMS
 *    and activates a loopback capture IAudioClient on the default render endpoint.
 *  - DllGetClassObject serves CLSID_MMDeviceEnumerator, the class mmdevapi.dll registers.
 *  - MediaDevice: default render/capture ids (device interface paths), the AQS selectors and the
 *    DefaultAudio{Render,Capture}DeviceChanged events, fed by an IMMNotificationClient on the
 *    notification thread of src/audio.cpp.
 */
#include "titania.h"
#include "com.h"
#include "com_server.h"
#include "util/stdcall_takes.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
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
struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

struct AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS_ {
    DWORD TargetProcessId;
    DWORD ProcessLoopbackMode;
};
struct AUDIOCLIENT_ACTIVATION_PARAMS_ {
    DWORD ActivationType;
    AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS_ ProcessLoopbackParams;
};
static_assert(sizeof(AUDIOCLIENT_ACTIVATION_PARAMS_) == 12, "AUDIOCLIENT_ACTIVATION_PARAMS ABI");

/* Process-loopback IAudioClient wrapper over the default render endpoint's WASAPI loopback stream. */
class ProcessLoopbackClient final : public tt_wasapi::IAudioClient3 {
    LONG refs_ = 1;
    tt_wasapi::IAudioClient3 *inner_;
    static constexpr DWORD kLoopbackFlag = 0x00020000u;     /* AUDCLNT_STREAMFLAGS_LOOPBACK */
    static constexpr DWORD kAutoConvertFlag = 0x80000000u;  /* AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM */
public:
    explicit ProcessLoopbackClient(tt_wasapi::IAudioClient3 *inner) : inner_(inner) {}
    ~ProcessLoopbackClient() { if (inner_) inner_->Release(); }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(i), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == tt_wasapi::IID_IAudioClient ||
            g == tt_wasapi::IID_IAudioClient2 || g == tt_wasapi::IID_IAudioClient3 ||
            g == IID_IAgileObject) {
            AddRef();
            return tt_com_qi_publish_ref(out, this, static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period,
                              const tt_wasapi::WAVEFORMATEX *fmt, const GUID *session) override
    {
        DWORD f = flags | kLoopbackFlag;
        if (mode == 0 /* AUDCLNT_SHAREMODE_SHARED */) f |= kAutoConvertFlag;
        return inner_->Initialize(mode, f, dur, period, fmt, session);
    }
    HRESULT WINAPI GetBufferSize(UINT32 *frames) override { return inner_->GetBufferSize(frames); }
    HRESULT WINAPI GetStreamLatency(REFERENCE_TIME *lat) override { return inner_->GetStreamLatency(lat); }
    HRESULT WINAPI GetCurrentPadding(UINT32 *frames) override { return inner_->GetCurrentPadding(frames); }
    HRESULT WINAPI IsFormatSupported(int mode, const tt_wasapi::WAVEFORMATEX *fmt, tt_wasapi::WAVEFORMATEX **closest) override
    {
        return inner_->IsFormatSupported(mode, fmt, closest);
    }
    HRESULT WINAPI GetMixFormat(tt_wasapi::WAVEFORMATEX **fmt) override { return inner_->GetMixFormat(fmt); }
    HRESULT WINAPI GetDevicePeriod(REFERENCE_TIME *def, REFERENCE_TIME *min) override
    {
        return inner_->GetDevicePeriod(def, min);
    }
    HRESULT WINAPI Start() override { return inner_->Start(); }
    HRESULT WINAPI Stop() override { return inner_->Stop(); }
    HRESULT WINAPI Reset() override { return inner_->Reset(); }
    HRESULT WINAPI SetEventHandle(HANDLE ev) override { return inner_->SetEventHandle(ev); }
    HRESULT WINAPI GetService(const GUID &iid, void **out) override { return inner_->GetService(iid, out); }
    HRESULT WINAPI IsOffloadCapable(int category, BOOL *capable) override { return inner_->IsOffloadCapable(category, capable); }
    HRESULT WINAPI SetClientProperties(const void *props) override { return inner_->SetClientProperties(props); }
    HRESULT WINAPI GetBufferSizeLimits(const tt_wasapi::WAVEFORMATEX *fmt, BOOL event, REFERENCE_TIME *min, REFERENCE_TIME *max) override
    {
        return inner_->GetBufferSizeLimits(fmt, event, min, max);
    }
    HRESULT WINAPI GetSharedModeEnginePeriod(const tt_wasapi::WAVEFORMATEX *fmt, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) override
    {
        return inner_->GetSharedModeEnginePeriod(fmt, def, fund, min, max);
    }
    HRESULT WINAPI GetCurrentSharedModeEnginePeriod(tt_wasapi::WAVEFORMATEX **fmt, UINT32 *period) override
    {
        return inner_->GetCurrentSharedModeEnginePeriod(fmt, period);
    }
    HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const tt_wasapi::WAVEFORMATEX *fmt, const GUID *session) override
    {
        return inner_->InitializeSharedAudioStream(flags | kLoopbackFlag | kAutoConvertFlag, period, fmt, session);
    }
};
} // namespace tt_mmdev

namespace {
using namespace tt_mmdev;
using tt_wmm::IMMDevice_;
using tt_wmm::IMMDeviceEnumerator_;
using tt_wmm::IMMDeviceActivator_;

constexpr const GUID &CLSID_MMDeviceEnumerator_ = tt_wasapi::CLSID_MMDeviceEnumerator;
constexpr const GUID &IID_IMMDeviceEnumerator_ = tt_wasapi::IID_IMMDeviceEnumerator;
constexpr const GUID &IID_IMMNotificationClient_ = tt_wasapi::IID_IMMNotificationClient;
TT_GUID(IID_IActivateAudioInterfaceAsyncOperation, 0x72A22D78, 0xCDE4, 0x431D, 0xB8, 0xCC, 0x84, 0x3A, 0x71, 0x19, 0x9B, 0x6D);
TT_GUID(IID_IDefaultAudioDeviceChangedEventArgs, 0x110F882F, 0x1C05, 0x4657, 0xA1, 0x8E, 0x47, 0xC9, 0xB6, 0x9F, 0x07, 0xAB);
TT_GUID(IID_IMediaDeviceStatics, 0xAA2D9A40, 0x909F, 0x4BBA, 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0);

enum { eRender = 0, eCapture = 1 };
/* the device interface classes of render and capture endpoints (DEVINTERFACE_AUDIO_RENDER/CAPTURE) */
const char16_t *const iface_class[2] = { u"{e6327cad-dcec-4949-ae8a-991e976a79d2}", u"{2eef81be-33fa-4800-9670-1cd474972c3f}" };
const char16_t path_prefix[] = u"\\\\?\\SWD#MMDEVAPI#";

#define MMDEV_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

IMMDeviceEnumerator_ *enumerator()
{
    IMMDeviceEnumerator_ *en = nullptr;
    tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    return en;
}

bool ieq(const WCHAR *a, const char16_t *b)
{
    return tt_wasapi::wstr_ieq(a, b);
}

HRESULT activate_process_loopback(const GUID &iid, const PROPVARIANT *params, tt::IUnknown **out)
{
    *out = nullptr;
    if (!params || params->vt != VT_BLOB ||
        params->blob.cbSize < sizeof(AUDIOCLIENT_ACTIVATION_PARAMS_) || !params->blob.pBlobData)
        return E_INVALIDARG;
    AUDIOCLIENT_ACTIVATION_PARAMS_ ap = {};
    memcpy(&ap, params->blob.pBlobData, sizeof(ap));
    if (ap.ActivationType != 1u /* AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK */ ||
        ap.ProcessLoopbackParams.ProcessLoopbackMode > 1u)
        return E_INVALIDARG;
    if (!(iid == IID_IUnknown || iid == tt_wasapi::IID_IAudioClient ||
          iid == tt_wasapi::IID_IAudioClient2 || iid == tt_wasapi::IID_IAudioClient3))
        return E_NOINTERFACE;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return E_OUTOFMEMORY;
    IMMDevice_ *dev = nullptr;
    HRESULT hr = en->GetDefaultAudioEndpoint(eRender, 0 /* eConsole */, &dev);
    en->Release();
    if (hr != S_OK || !dev) return hr != S_OK ? hr : E_FAIL;
    void *raw_ac = nullptr;
    hr = dev->Activate(tt_wasapi::IID_IAudioClient3, 1 /* CLSCTX_INPROC_SERVER */, nullptr, &raw_ac);
    dev->Release();
    if (hr != S_OK || !raw_ac) return hr != S_OK ? hr : E_FAIL;
    auto *wrap = new (std::nothrow) ProcessLoopbackClient((tt_wasapi::IAudioClient3 *)raw_ac);
    if (!wrap) { ((tt_wasapi::IAudioClient3 *)raw_ac)->Release(); return E_OUTOFMEMORY; }
    void *qi_out = nullptr;
    hr = wrap->QueryInterface(iid, &qi_out);
    wrap->Release();
    if (hr == S_OK) *out = (tt::IUnknown *)qi_out;
    return hr;
}

    /* the endpoint a device interface path names: "{DEVINTERFACE_AUDIO_RENDER}" (the default render
 * endpoint, following the user's default) or "\\?\SWD#MMDEVAPI#<endpoint id>#{interface class}"
 * (with optional "{N}." prefix; MediaDevice's ids, DeviceInformation.Id) */
HRESULT resolve(const WCHAR *path, IMMDevice_ **out)
{
    *out = nullptr;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return E_OUTOFMEMORY;
    HRESULT hr;
    if (ieq(path, iface_class[eRender]) || ieq(path, iface_class[eCapture]))
        hr = en->GetDefaultAudioEndpoint(ieq(path, iface_class[eRender]) ? eRender : eCapture, 0 /* eConsole */, out);
    else if (ieq(path, u"VAD\\Process_Loopback"))
        hr = E_INVALIDARG; /* handled directly by AsyncOp::run with activationParams */
    else {
        const WCHAR *id_begin = nullptr, *cls = nullptr;
        size_t id_len = 0;
        if (tt_wasapi::parse_swd_device_path(path, &id_begin, &id_len, &cls)) {
            std::u16string id;
            if (!tt::try_str_reserve(id, id_len)) { en->Release(); return E_OUTOFMEMORY; }
            id.assign((const char16_t *)id_begin, id_len);
            /* the interface class must be the endpoint's: render endpoints are {0.0.0...}, capture {0.0.1...} */
            int flow = id.size() > 5 && id[5] == u'1' ? eCapture : eRender;
            if (!cls || !ieq(cls, iface_class[flow])) { en->Release(); return E_INVALIDARG; }
            hr = en->GetDevice((const WCHAR *)id.c_str(), out);
        } else {
            /* Windows ActivateAudioInterfaceAsync only accepts device interface paths
             * (\\?\SWD#MMDEVAPI#...), DEVINTERFACE_AUDIO_RENDER/CAPTURE, or VAD\Process_Loopback;
             * bare endpoint IDs or bogus strings fail with HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND). */
            hr = (HRESULT)0x80070002;
        }
    }
    en->Release();
    return hr;
}

/* ------------------------------------------------------------------ ActivateAudioInterfaceAsync */

class AsyncOp final : public IActivateAudioInterfaceAsyncOperation {
    LONG refs_ = 1;
public:
    std::u16string path;
    GUID iid;
    PROPVARIANT params{}, *params_p = nullptr;
    tt::ComBox<IActivateAudioInterfaceCompletionHandler> handler;
    HRESULT result = E_FAIL;
    tt::IUnknown *iface = nullptr;
    int done = 0;   /* set (release) once result and iface are final */

    AsyncOp(std::u16string p, const GUID &i, tt::ComBox<IActivateAudioInterfaceCompletionHandler> h)
        : path(std::move(p)), iid(i), handler(std::move(h)) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsyncOp *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->iface || self->handler) {
            tt::UnwindUndo retry(self, destroy);
            if (tt::IUnknown *u = self->iface) {
                self->iface = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(u);
            }
            if (auto *hn = self->handler.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                hn->release();
            }
            retry.end();
        }
        delete self;
    }
    ~AsyncOp()
    {
        if (params.vt == VT_BLOB) free(params.blob.pBlobData);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(i), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IActivateAudioInterfaceAsyncOperation || g == IID_IAgileObject) {
            AddRef();
            return tt_com_qi_publish_ref(out, this, static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP GetActivateResult(HRESULT *hr, tt::IUnknown **out) override
    {
        if (!hr || !out) return E_POINTER;
        if (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) return E_ILLEGAL_METHOD_CALL;   /* before the completion */
        if (!tt_mem_writable(hr, sizeof(*hr)) || !tt_probe_out_ptr((void **)out)) return E_POINTER;
        tt::IUnknown *u = iface;
        if (u) u->AddRef();
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hr), static_cast<uint32_t>(result)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), u)) {
            if (u) tt_com_release_safe_ms(u);
            return E_POINTER;
        }
        return S_OK;
    }
    void run()
    {
        if (ieq((const WCHAR *)path.c_str(), u"VAD\\Process_Loopback")) {
            result = activate_process_loopback(iid, params_p, &iface);
        } else {
            IMMDevice_ *dev = nullptr;
            result = resolve((const WCHAR *)path.c_str(), &dev);
            if (result == S_OK) {
                void *o = nullptr;
                result = dev->Activate(iid, 1 /* CLSCTX_INPROC_SERVER */, params_p, &o);
                iface = result == S_OK ? (tt::IUnknown *)o : nullptr;
                dev->Release();
            }
        }
        __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
        if (IActivateAudioInterfaceCompletionHandler *h = handler.get(); h && tt_probe_com_slots(h, { 3 }, false)) {
            tt::AppCall app;
            h->ActivateCompleted(this);
        }
    }
};

DWORD WINAPI activate_work(void *ctx)
{
    AsyncOp *op = (AsyncOp *)ctx;
    /* Windows completes on an MTA worker: the handler sees the MTA (CoInitializeEx(STA) there fails
     * with RPC_E_CHANGED_MODE), and the pool thread is left without an apartment afterwards */
    typedef HRESULT (WINAPI *coinit_fn)(void *, DWORD);
    typedef void (WINAPI *couninit_fn)(void);
    static void *coinit_s, *couninit_s;
    coinit_fn coinit = (coinit_fn)tt_cached_builtin(&coinit_s, "ole32", "CoInitializeEx");
    couninit_fn couninit = (couninit_fn)tt_cached_builtin(&couninit_s, "ole32", "CoUninitialize");
    struct WorkState { AsyncOp *op; couninit_fn couninit; bool inited; };
    WorkState *st = new (std::nothrow) WorkState{ op, couninit, false };
    if (!st) {
        HRESULT ci = coinit ? coinit(nullptr, 0 /* COINIT_MULTITHREADED */) : E_FAIL;
        op->run();
        if (ci >= 0 && couninit) couninit();
        op->Release();
        return 0;
    }
    auto finish = [](void *p) {
        WorkState *s = (WorkState *)p;
        AsyncOp *o = s->op;
        couninit_fn cu = s->couninit;
        bool inited = s->inited;
        delete s;
        if (inited && cu) cu();
        o->Release();   /* the work item's reference */
    };
    tt::UnwindUndo undo(st, finish);
    HRESULT ci = coinit ? coinit(nullptr, 0 /* COINIT_MULTITHREADED */) : E_FAIL;
    st->inited = (ci >= 0);
    op->run();
    undo.end();
    finish(st);
    return 0;
}

} // namespace

static WINAPI HRESULT tt_ActivateAudioInterfaceAsync(const WCHAR *path, const GUID *iid, PROPVARIANT *params,
                                                     IActivateAudioInterfaceCompletionHandler *handler,
                                                     IActivateAudioInterfaceAsyncOperation **op_out)
{
    if (op_out && !tt::com_clear(op_out)) return E_POINTER;
    if (!iid || !op_out) return E_POINTER;
    if (!path || !handler) return E_INVALIDARG;
    {
        typedef HRESULT (WINAPI *cgat_t)(int *, int *);
        auto cgat = MMDEV_API("ole32", "CoGetApartmentType", cgat_t);
        if (cgat) {
            int apt = -1, qual = 0;
            HRESULT ahr = cgat(&apt, &qual);
            if (ahr < 0) return ahr;
            if (qual == 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */) return (HRESULT)0x8000000Eu /* E_ILLEGAL_METHOD_CALL */;
        } else if (tt_com_apartment() < 0) {
            return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
        }
    }
    if (!tt_mem_readable(path, sizeof(WCHAR)) || !tt_mem_readable(iid, sizeof(GUID)) ||
        !tt_mem_readable(handler, sizeof(void *)))
        return E_POINTER;
    struct AsyncInit {
        std::u16string path;
        BYTE *blob = nullptr;
        ~AsyncInit() { free(blob); }
    };
    auto *init = new (std::nothrow) AsyncInit();
    if (!init) return E_OUTOFMEMORY;
    tt::UnwindUndo init_undo(init, [](void *p) { delete static_cast<AsyncInit *>(p); });
    tt_probe_str_status pst = tt_peek_cstr_u16(path, init->path, SIZE_MAX, true);
    if (pst != TT_PROBE_STR_OK) {
        init_undo.end();
        delete init;
        return pst == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_POINTER;
    }
    if (!tt_probe_com_slots(handler, { 1, 2, 3 }, false)) { init_undo.end(); delete init; return E_POINTER; }
    GUID iid_copy = {};
    if (!tt_peek_copy(&iid_copy, iid, sizeof(iid_copy))) { init_undo.end(); delete init; return E_POINTER; }
    PROPVARIANT params_copy = {};
    bool has_params = false;
    if (params) {
        if (!tt_peek_copy(&params_copy, params, sizeof(params_copy))) { init_undo.end(); delete init; return E_POINTER; }
        has_params = true;
        if (params_copy.vt == VT_BLOB) {
            BYTE *src = params_copy.blob.pBlobData;
            ULONG cb = params_copy.blob.cbSize;
            params_copy.blob.pBlobData = nullptr;
            if (cb) {
                if (!src || !tt_mem_readable(src, cb)) { init_undo.end(); delete init; return E_POINTER; }
                if (!tt::try_alloc_probe(cb)) { init_undo.end(); delete init; return E_OUTOFMEMORY; }
                init->blob = (BYTE *)malloc(cb);
                if (!init->blob) { init_undo.end(); delete init; return E_OUTOFMEMORY; }
                if (!tt_peek_copy(init->blob, src, cb)) { init_undo.end(); delete init; return E_POINTER; }
                params_copy.blob.pBlobData = init->blob;
            }
        } else if (params_copy.vt != VT_EMPTY && !(params_copy.vt >= VT_I2 && params_copy.vt <= VT_R8) && params_copy.vt != VT_BOOL &&
                   params_copy.vt != VT_ERROR && !(params_copy.vt >= VT_I1 && params_copy.vt <= VT_UINT) && params_copy.vt != VT_HRESULT) {
            params_copy.vt = VT_EMPTY;   /* no pointers into the program's memory are kept (no interface takes one) */
        }
    }
    auto hbox = tt::ComBox<IActivateAudioInterfaceCompletionHandler>::retain(handler);
    if (!hbox) { init_undo.end(); delete init; return E_OUTOFMEMORY; }
    AsyncOp *op = new (std::nothrow) AsyncOp(std::move(init->path), iid_copy, std::move(hbox));
    if (!op) { init_undo.end(); delete init; return E_OUTOFMEMORY; }
    init->blob = nullptr;   /* ownership transferred to op->params.blob.pBlobData */
    init_undo.end();
    delete init;
    if (has_params) {
        op->params = params_copy;
        op->params_p = &op->params;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(op_out), static_cast<IActivateAudioInterfaceAsyncOperation *>(op))) {
        op->Release();
        return E_POINTER;
    }
    op->AddRef();   /* the work item's */
    typedef BOOL (WINAPI *quwi_fn)(DWORD (WINAPI *)(void *), void *, ULONG);
    if (!MMDEV_API("kernel32", "QueueUserWorkItem", quwi_fn)(activate_work, op, 0)) {
        (void)tt::com_clear(op_out);
        op->Release(); op->Release();
        return E_OUTOFMEMORY;
    }
    return S_OK;
}

/* mmdevapi.dll serves MMDeviceEnumerator: always its own factory (as Windows, not a class the program
 * registered with CoRegisterClassObject) */
WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_mmdevapi_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID cg{}, ig{};
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig)) return E_POINTER;
    if (!(cg == CLSID_MMDeviceEnumerator_)) return CLASS_E_CLASSNOTAVAILABLE;
    HRESULT hr = tt_com_builtin_class_object(cg, ig, out);
    return hr == REGDB_E_CLASSNOTREG ? CLASS_E_CLASSNOTAVAILABLE : hr;
}
static WINAPI HRESULT tt_mmdevapi_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_mmdevapi_DllRegisterServer(void) { return S_OK; }

/* audioses.dll: the WASAPI audio session / client activation COM server (Chromium's CoreAudioUtil::IsSupported
 * preloads %WINDIR%\system32\audioses.dll to verify WASAPI availability). Serves IMMDeviceActivator class
 * factories for the WASAPI endpoint interfaces implemented in src/audio.cpp. */
namespace {
constexpr const GUID &IID_IMMDeviceActivator_ = tt_wasapi::IID_IMMDeviceActivator;
constexpr const GUID &IID_IAudioClient_ = tt_wasapi::IID_IAudioClient;
constexpr const GUID &IID_IAudioClient2_ = tt_wasapi::IID_IAudioClient2;
constexpr const GUID &IID_IAudioClient3_ = tt_wasapi::IID_IAudioClient3;
constexpr const GUID &IID_IAudioSessionManager_ = tt_wasapi::IID_IAudioSessionManager;
constexpr const GUID &IID_IAudioSessionManager2_ = tt_wasapi::IID_IAudioSessionManager2;
constexpr const GUID &IID_IAudioEndpointVolume_ = tt_wasapi::IID_IAudioEndpointVolume;
constexpr const GUID &IID_IAudioEndpointVolumeEx_ = tt_wasapi::IID_IAudioEndpointVolumeEx;
constexpr const GUID &IID_IAudioMeterInformation_ = tt_wasapi::IID_IAudioMeterInformation;
constexpr const GUID &IID_ISpatialAudioClient_ = tt_wasapi::IID_ISpatialAudioClient;
constexpr const GUID &IID_ISpatialAudioClient2_ = tt_wasapi::IID_ISpatialAudioClient2;

class AudioSesActivator final : public tt::Com<AudioSesActivator, IMMDeviceActivator_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMMDeviceActivator_ }); }
    HRESULT WINAPI Activate(const GUID &iid, IMMDevice_ *dev, PROPVARIANT *params, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g) || !dev || !tt_probe_com_slots(dev, { 3 }, false)) return E_POINTER;
        tt::AppCall app;
        return dev->Activate(g, 0x17 /* CLSCTX_ALL */, params, out);
    }
};
class AudioSesFactory final : public tt::Com<AudioSesFactory, IClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto *a = new (std::nothrow) AudioSesActivator();
        if (!a) return E_OUTOFMEMORY;
        HRESULT hr = a->QueryInterface(iid, out);
        a->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
bool audioses_clsid_ok(const GUID &g)
{
    return g == IID_IAudioClient_ || g == IID_IAudioClient2_ || g == IID_IAudioClient3_ ||
           g == IID_ISpatialAudioClient_ || g == IID_ISpatialAudioClient2_ ||
           g == IID_IAudioSessionManager_ || g == IID_IAudioSessionManager2_ ||
           g == IID_IAudioEndpointVolume_ || g == IID_IAudioEndpointVolumeEx_ || g == IID_IAudioMeterInformation_;
}
} // namespace
static WINAPI HRESULT tt_audioses_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID cg{}, ig{};
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig)) return E_POINTER;
    if (!audioses_clsid_ok(cg)) return CLASS_E_CLASSNOTAVAILABLE;
    auto *f = new (std::nothrow) AudioSesFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(ig, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_audioses_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_audioses_DllRegisterServer(void) { return S_OK; }

/* ------------------------------------------------------------------ winmm driver entry points
 *
 * mmdevapi.dll is also the winmm audio driver: DriverProc answers the installable-driver messages,
 * modMessage/midMessage/auxMessage the MIDI out, MIDI in and auxiliary device messages. MIDI out
 * goes to winmm's own MIDI devices (the instance word holds the midiOut handle; callbacks go to the
 * MIDIOPENDESC's callback with its handle and instance, as DriverCallback would); there are no MIDI
 * in or auxiliary devices. */
namespace {

enum : UINT {
    DRV_LOAD_ = 1, DRV_REMOVE_ = 10, DRVM_INIT_ = 100, DRVM_EXIT_ = 101, DRVM_DISABLE_ = 102, DRVM_ENABLE_ = 103,
    MMSYSERR_NOERROR_ = 0, MMSYSERR_BADDEVICEID_ = 2, MMSYSERR_NOTSUPPORTED_ = 8, MMSYSERR_INVALHANDLE_ = 5, MMSYSERR_INVALPARAM_ = 11,
    MMSYSERR_NOMEM_ = 7,
    MODM_GETNUMDEVS = 1, MODM_GETDEVCAPS = 2, MODM_OPEN = 3, MODM_CLOSE = 4, MODM_PREPARE = 5, MODM_UNPREPARE = 6, MODM_DATA = 7,
    MODM_LONGDATA = 8, MODM_RESET = 9, MODM_GETVOLUME = 10, MODM_SETVOLUME = 11,
    MIDM_GETNUMDEVS = 53, MIDM_GETDEVCAPS = 54, MIDM_OPEN = 55, MIDM_CLOSE = 56, MIDM_PREPARE = 57, MIDM_UNPREPARE = 58,
    MIDM_ADDBUFFER = 59, MIDM_START = 60, MIDM_STOP = 61, MIDM_RESET = 62,
    AUXDM_GETNUMDEVS = 3, AUXDM_GETDEVCAPS = 4, AUXDM_GETVOLUME = 5, AUXDM_SETVOLUME = 6,
    CALLBACK_TYPEMASK_ = 0x70000, CALLBACK_WINDOW_ = 0x10000, CALLBACK_THREAD_ = 0x20000, CALLBACK_FUNCTION_ = 0x30000,
    CALLBACK_EVENT_ = 0x50000,
};
struct MidiOpenDesc { HANDLE hMidi; DWORD_PTR callback, instance, devnode; };

struct DrvMidi {
    DrvMidi *next = nullptr;   /* intrusive registry under g_drv_midi_lock */
    DrvMidi *next_retired = nullptr;
    HANDLE out = nullptr;      /* winmm's midiOut/midiIn handle */
    MidiOpenDesc desc = {};
    DWORD flags = 0;
    unsigned refs = 1;         /* 1 for open handle + 1 per in-flight call */
    bool closing = false;
};
pthread_mutex_t g_drv_midi_lock = PTHREAD_MUTEX_INITIALIZER;
DrvMidi *g_drv_midi_head = nullptr;
DrvMidi *g_drv_midi_retired = nullptr;
void drain_retired_drv_midi();
TT_RETIRE_DRAIN_HOOK(drv_midi_retire_hook, drain_retired_drv_midi)
void repush_retired_drv_midi(void *p)
{
    auto *rem = static_cast<DrvMidi *>(p);
    if (!rem) return;
    DrvMidi *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(g_drv_midi_lock);
        tail->next_retired = g_drv_midi_retired;
        __atomic_store_n(&g_drv_midi_retired, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&drv_midi_retire_hook);
}
void drain_retired_drv_midi()
{
    if (__builtin_expect(!__atomic_load_n(&g_drv_midi_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&drv_midi_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_drv_midi, /*at_end=*/true);
    DrvMidi *list = nullptr;
    {
        tt::SysvScopedLock l(g_drv_midi_lock);
        list = g_drv_midi_retired;
        __atomic_store_n(&g_drv_midi_retired, (DrvMidi *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        DrvMidi *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}

/* DriverCallback for the program's MIDIOPENDESC */
void WINAPI drv_midi_cb(HANDLE, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    MidiOpenDesc desc = {};
    DWORD flags = 0;
    {
        DrvMidi *want = (DrvMidi *)inst;
        tt::ScopedLock l(g_drv_midi_lock);
        bool found = false;
        for (DrvMidi *m = g_drv_midi_head; m; m = m->next) {
            if (m == want) { desc = m->desc; flags = m->flags; found = true; break; }
        }
        if (!found) return;
    }
    switch (flags & CALLBACK_TYPEMASK_) {
    case CALLBACK_FUNCTION_:
        if (desc.callback && tt_code_callable((void *)desc.callback)) {
            tt::AppCall app;
            ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))desc.callback)(desc.hMidi, msg, desc.instance, p1, p2);
        }
        break;
    case CALLBACK_WINDOW_:
        MMDEV_API("user32", "PostMessageW", BOOL (WINAPI *)(HANDLE, UINT, UINT_PTR, LONG_PTR))((HANDLE)desc.callback, msg, (UINT_PTR)desc.hMidi, (LONG_PTR)p1);
        break;
    case CALLBACK_THREAD_:
        MMDEV_API("user32", "PostThreadMessageW", BOOL (WINAPI *)(DWORD, UINT, UINT_PTR, LONG_PTR))((DWORD)desc.callback, msg, (UINT_PTR)desc.hMidi, (LONG_PTR)p1);
        break;
    case CALLBACK_EVENT_:
        MMDEV_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))((HANDLE)desc.callback);
        break;
    default: break;
    }
}

void drv_midi_register(DrvMidi *m, tt::UnwindUndo *u = nullptr)
{
    tt::SysvScopedLock l(g_drv_midi_lock);
    m->refs = 2;   /* 1 open-handle ref + 1 caller ref while OPEN runs */
    m->next = g_drv_midi_head;
    g_drv_midi_head = m;
    if (u) u->held(m);
}
DrvMidi *drv_midi_acquire(DWORD_PTR user, bool for_close, tt::UnwindUndo *u = nullptr)
{
    if (!user) return nullptr;
    DrvMidi *want = (DrvMidi *)user;
    tt::SysvScopedLock l(g_drv_midi_lock);
    for (DrvMidi *m = g_drv_midi_head; m; m = m->next) {
        if (m == want) {
            if (m->closing) return nullptr;
            if (for_close) m->closing = true;
            m->refs++;
            if (u) u->held(m);
            return m;
        }
    }
    return nullptr;
}
bool drv_midi_release_locked(DrvMidi *m) { return --m->refs == 0; }
bool drv_midi_drop_open_locked(DrvMidi *m)
{
    for (DrvMidi **pp = &g_drv_midi_head; *pp; pp = &(*pp)->next) {
        if (*pp == m) {
            *pp = m->next;
            m->next = nullptr;
            m->refs--;   /* drop open-handle ref */
            break;
        }
    }
    return --m->refs == 0;   /* drop caller ref */
}
void drv_midi_release(DrvMidi *m, tt::UnwindUndo *u = nullptr)
{
    bool del = false;
    {
        tt::NoStop ns;
        tt::SysvScopedLock l(g_drv_midi_lock);
        if (u) u->end();
        del = drv_midi_release_locked(m);
    }
    if (del) delete m;
    drain_retired_drv_midi();
}
void drv_midi_release_unwind(void *p)
{
    if (!p) return;
    DrvMidi *m = (DrvMidi *)p;
    tt::PlainLock l(g_drv_midi_lock);
    if (drv_midi_release_locked(m)) {
        m->next_retired = g_drv_midi_retired;
        __atomic_store_n(&g_drv_midi_retired, m, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&drv_midi_retire_hook);
    }
}
void drv_midi_drop_open(DrvMidi *m, tt::UnwindUndo *u = nullptr)
{
    bool del = false;
    {
        tt::NoStop ns;
        tt::SysvScopedLock l(g_drv_midi_lock);
        if (u) u->end();
        del = drv_midi_drop_open_locked(m);
    }
    if (del) delete m;
    drain_retired_drv_midi();
}
void drv_midi_drop_open_unwind(void *p)
{
    if (!p) return;
    DrvMidi *m = (DrvMidi *)p;
    tt::PlainLock l(g_drv_midi_lock);
    if (drv_midi_drop_open_locked(m)) {
        m->next_retired = g_drv_midi_retired;
        __atomic_store_n(&g_drv_midi_retired, m, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&drv_midi_retire_hook);
    }
}
void drv_midi_unclose(DrvMidi *m, tt::UnwindUndo *u = nullptr)
{
    bool del = false;
    {
        tt::NoStop ns;
        tt::SysvScopedLock l(g_drv_midi_lock);
        if (u) u->end();
        m->closing = false;
        del = (--m->refs == 0);
    }
    if (del) delete m;
    drain_retired_drv_midi();
}

} // namespace

static WINAPI LRESULT tt_DriverProc(DWORD_PTR, HANDLE, UINT msg, LPARAM, LPARAM)
{
    /* DRV_LOAD .. DRV_REMOVE: load, enable, open, close, disable, free, query configure, configure, install, remove;
     * anything else is DefDriverProc's: 0 */
    return msg >= DRV_LOAD_ && msg <= DRV_REMOVE_ ? 1 : 0;
}
static WINAPI DWORD tt_auxMessage(UINT, UINT msg, DWORD_PTR, DWORD_PTR, DWORD_PTR)
{
    switch (msg) {
    case DRVM_INIT_: case DRVM_EXIT_: case DRVM_ENABLE_: case DRVM_DISABLE_: return MMSYSERR_NOERROR_;
    case AUXDM_GETNUMDEVS: return 0;   /* no auxiliary devices (CD audio, line in) */
    case AUXDM_GETDEVCAPS: case AUXDM_GETVOLUME: case AUXDM_SETVOLUME: return MMSYSERR_BADDEVICEID_;
    default: return MMSYSERR_NOTSUPPORTED_;
    }
}
static WINAPI DWORD tt_midMessage(UINT dev, UINT msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    switch (msg) {
    case DRVM_INIT_: case DRVM_EXIT_: case DRVM_ENABLE_: case DRVM_DISABLE_: return MMSYSERR_NOERROR_;
    case MIDM_GETNUMDEVS: return MMDEV_API("winmm", "midiInGetNumDevs", UINT (WINAPI *)(void))();
    case MIDM_GETDEVCAPS:
        if (dev >= MMDEV_API("winmm", "midiInGetNumDevs", UINT (WINAPI *)(void))()) return MMSYSERR_BADDEVICEID_;
        return MMDEV_API("winmm", "midiInGetDevCapsW", UINT (WINAPI *)(UINT_PTR, void *, UINT))(dev, (void *)p1, (UINT)p2);
    case MIDM_OPEN: {
        const MidiOpenDesc *d = (const MidiOpenDesc *)p1;
        MidiOpenDesc desc_copy;
        if (!user || !d || !tt_mem_writable((void *)user, sizeof(DWORD_PTR)) || !tt_peek_copy(&desc_copy, d, sizeof(desc_copy)))
            return MMSYSERR_INVALPARAM_;
        if (dev >= MMDEV_API("winmm", "midiInGetNumDevs", UINT (WINAPI *)(void))()) return MMSYSERR_BADDEVICEID_;
        drain_retired_drv_midi();
        DrvMidi *m = new (std::nothrow) DrvMidi;
        if (!m) return MMSYSERR_NOMEM_;
        m->desc = desc_copy;
        m->flags = (DWORD)p2;
        tt::UnwindUndo m_undo(nullptr, drv_midi_release_unwind, true);
        {
            tt::NoStop ns;
            drv_midi_register(m, &m_undo);
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(user), m)) {
            drv_midi_drop_open(m, &m_undo);
            return MMSYSERR_INVALPARAM_;
        }
        DWORD r = MMDEV_API("winmm", "midiInOpen", UINT (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD))(
            &m->out, dev, (DWORD_PTR)drv_midi_cb, (DWORD_PTR)m, CALLBACK_FUNCTION_ | (DWORD)(p2 & ~(DWORD_PTR)CALLBACK_TYPEMASK_));
        if (r) { (void)tt::com_clear(reinterpret_cast<void **>(user)); drv_midi_drop_open(m, &m_undo); }
        else drv_midi_release(m, &m_undo);
        return r;
    }
    case MIDM_PREPARE: case MIDM_UNPREPARE: return MMSYSERR_NOTSUPPORTED_;
    default: break;
    }
    if (msg < MIDM_CLOSE || msg > MIDM_RESET) return MMSYSERR_NOTSUPPORTED_;
    tt::UnwindUndo m_undo(nullptr, msg == MIDM_CLOSE ? drv_midi_drop_open_unwind : drv_midi_release_unwind, true);
    DrvMidi *m = drv_midi_acquire(user, msg == MIDM_CLOSE, &m_undo);
    if (!m) return MMSYSERR_INVALHANDLE_;
    HANDLE out = __atomic_load_n(&m->out, __ATOMIC_ACQUIRE);
    if (msg == MIDM_CLOSE) {
        DWORD r = MMDEV_API("winmm", "midiInClose", UINT (WINAPI *)(HANDLE))(out);
        if (!r) drv_midi_drop_open(m, &m_undo);
        else drv_midi_unclose(m, &m_undo);
        return r;
    }
    DWORD r = MMSYSERR_NOTSUPPORTED_;
    switch (msg) {
    case MIDM_ADDBUFFER: r = MMDEV_API("winmm", "midiInAddBuffer", UINT (WINAPI *)(HANDLE, void *, UINT))(out, (void *)p1, (UINT)p2); break;
    case MIDM_START: r = MMDEV_API("winmm", "midiInStart", UINT (WINAPI *)(HANDLE))(out); break;
    case MIDM_STOP: r = MMDEV_API("winmm", "midiInStop", UINT (WINAPI *)(HANDLE))(out); break;
    case MIDM_RESET: r = MMDEV_API("winmm", "midiInReset", UINT (WINAPI *)(HANDLE))(out); break;
    default: break;
    }
    drv_midi_release(m, &m_undo);
    return r;
}
static WINAPI DWORD tt_modMessage(UINT dev, UINT msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    switch (msg) {
    case DRVM_INIT_: case DRVM_EXIT_: case DRVM_ENABLE_: case DRVM_DISABLE_: return MMSYSERR_NOERROR_;
    case MODM_GETNUMDEVS: return MMDEV_API("winmm", "midiOutGetNumDevs", UINT (WINAPI *)(void))();
    case MODM_GETDEVCAPS:
        if (dev >= MMDEV_API("winmm", "midiOutGetNumDevs", UINT (WINAPI *)(void))()) return MMSYSERR_BADDEVICEID_;
        return MMDEV_API("winmm", "midiOutGetDevCapsW", UINT (WINAPI *)(UINT_PTR, void *, UINT))(dev, (void *)p1, (UINT)p2);
    case MODM_OPEN: {
        const MidiOpenDesc *d = (const MidiOpenDesc *)p1;
        MidiOpenDesc desc_copy;
        if (!user || !d || !tt_mem_writable((void *)user, sizeof(DWORD_PTR)) || !tt_peek_copy(&desc_copy, d, sizeof(desc_copy)))
            return MMSYSERR_INVALPARAM_;
        if (dev >= MMDEV_API("winmm", "midiOutGetNumDevs", UINT (WINAPI *)(void))()) return MMSYSERR_BADDEVICEID_;
        drain_retired_drv_midi();
        DrvMidi *m = new (std::nothrow) DrvMidi;
        if (!m) return MMSYSERR_NOMEM_;
        m->desc = desc_copy;
        m->flags = (DWORD)p2;
        tt::UnwindUndo m_undo(nullptr, drv_midi_release_unwind, true);
        {
            tt::NoStop ns;
            drv_midi_register(m, &m_undo);
        }
        /* stored before winmm's MOM_OPEN arrives: the program may send from its callback */
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(user), m)) {
            drv_midi_drop_open(m, &m_undo);
            return MMSYSERR_INVALPARAM_;
        }
        DWORD r = MMDEV_API("winmm", "midiOutOpen", UINT (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD))(
            &m->out, dev, (DWORD_PTR)drv_midi_cb, (DWORD_PTR)m, CALLBACK_FUNCTION_ | (DWORD)(p2 & ~(DWORD_PTR)CALLBACK_TYPEMASK_));
        if (r) { (void)tt::com_clear(reinterpret_cast<void **>(user)); drv_midi_drop_open(m, &m_undo); }
        else drv_midi_release(m, &m_undo);
        return r;
    }
    case MODM_PREPARE: case MODM_UNPREPARE: return MMSYSERR_NOTSUPPORTED_;   /* winmm prepares the headers itself */
    default: break;
    }
    if (msg < MODM_CLOSE || msg > MODM_SETVOLUME) return MMSYSERR_NOTSUPPORTED_;
    tt::UnwindUndo m_undo(nullptr, msg == MODM_CLOSE ? drv_midi_drop_open_unwind : drv_midi_release_unwind, true);
    DrvMidi *m = drv_midi_acquire(user, msg == MODM_CLOSE, &m_undo);
    if (!m) return MMSYSERR_INVALHANDLE_;
    HANDLE out = __atomic_load_n(&m->out, __ATOMIC_ACQUIRE);
    if (msg == MODM_CLOSE) {
        DWORD r = MMDEV_API("winmm", "midiOutClose", UINT (WINAPI *)(HANDLE))(out);   /* MOM_CLOSE goes out from here */
        if (!r) drv_midi_drop_open(m, &m_undo);
        else drv_midi_unclose(m, &m_undo);
        return r;
    }
    DWORD r = MMSYSERR_NOTSUPPORTED_;
    switch (msg) {
    case MODM_DATA: r = MMDEV_API("winmm", "midiOutShortMsg", UINT (WINAPI *)(HANDLE, DWORD))(out, (DWORD)p1); break;
    case MODM_LONGDATA: r = MMDEV_API("winmm", "midiOutLongMsg", UINT (WINAPI *)(HANDLE, void *, UINT))(out, (void *)p1, (UINT)p2); break;
    case MODM_RESET: r = MMDEV_API("winmm", "midiOutReset", UINT (WINAPI *)(HANDLE))(out); break;
    case MODM_GETVOLUME: r = MMDEV_API("winmm", "midiOutGetVolume", UINT (WINAPI *)(HANDLE, DWORD *))(out, (DWORD *)p1); break;
    case MODM_SETVOLUME: r = MMDEV_API("winmm", "midiOutSetVolume", UINT (WINAPI *)(HANDLE, DWORD))(out, (DWORD)p1); break;
    default: break;
    }
    drv_midi_release(m, &m_undo);
    return r;
}

static WINAPI HRESULT tt_mmdevapi_ord_stub(void) { return E_NOTIMPL; }

WINAPI int64_t tt_TitaniaAudioTest(int what);   /* audio.cpp: test hook */
TT_EXPORTS("mmdevapi", mmdevapi, TT_X(ActivateAudioInterfaceAsync), TT_X(DriverProc), TT_X(auxMessage), TT_X(midMessage), TT_X(modMessage), TT_X(TitaniaAudioTest),
    { "DllGetClassObject", (void *)tt_mmdevapi_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_mmdevapi_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_mmdevapi_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_mmdevapi_DllRegisterServer },
    { "#2", (void *)tt_mmdevapi_ord_stub }, { "#3", (void *)tt_mmdevapi_ord_stub }, { "#4", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 3) },
    { "#5", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#6", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#7", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) },
    { "#8", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#9", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#10", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) },
    { "#11", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#12", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#13", (void *)tt_mmdevapi_ord_stub },
    { "#14", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#15", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 1) }, { "#16", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 4) },
    { "#18", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#19", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 3) }, { "#20", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 3) },
    { "#21", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#22", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#23", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) },
    { "#24", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#25", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#26", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) },
    { "#27", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 6) }, { "#28", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#29", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) },
    { "#30", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#31", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#32", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 4) },
    { "#33", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) }, { "#34", (void *)TT_TAKES(tt_mmdevapi_ord_stub, 2) })
TT_EXPORTS("audioses", audioses,
    { "DllGetClassObject", (void *)tt_audioses_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_audioses_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_audioses_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_audioses_DllRegisterServer })

/* ------------------------------------------------------------------ Windows.Media.Devices.MediaDevice */

namespace {

[[gnu::noinline]] HRESULT WINAPI TT_NOSP poke_hstring(const char16_t *s, HSTRING *out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    HSTRING hs = nullptr;
    HRESULT hr = tt_hstring_create(s, &hs);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), hs)) {
        tt_hstring_delete(hs);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT class_name(const char16_t *n, HSTRING *out) { return poke_hstring(n, out); }
HRESULT trust(int *t) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), 0u /* BaseTrust */) ? S_OK : E_POINTER; }

/* the default endpoint's device interface path; no default endpoint: an empty string */
bool try_interface_path(int flow, const WCHAR *id, std::u16string &out)
{
    out.clear();
    if (!id || !*id) return true;
    const char16_t *cls = iface_class[flow];
    size_t n1 = std::char_traits<char16_t>::length(path_prefix);
    size_t n2 = std::char_traits<char16_t>::length((const char16_t *)id);
    size_t n3 = std::char_traits<char16_t>::length(cls);
    size_t total = 0;
    if (!tt::checked_add(n1, n2, &total) || !tt::checked_add(total, (size_t)1, &total) ||
        !tt::checked_add(total, n3, &total) || !tt::try_str_reserve(out, total))
        return false;
    out.append(path_prefix, n1);
    out.append((const char16_t *)id, n2);
    out.push_back(u'#');
    out.append(cls, n3);
    return true;
}

HRESULT default_id(int flow, int role, HSTRING *out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (role != 0 /* Default */ && role != 1 /* Communications */) return E_INVALIDARG;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return E_OUTOFMEMORY;
    IMMDevice_ *d = nullptr;
    WCHAR *id = nullptr;
    if (en->GetDefaultAudioEndpoint(flow, role ? 2 /* eCommunications */ : 0 /* eConsole */, &d) == S_OK) { d->GetId(&id); d->Release(); }
    en->Release();
    std::u16string s;
    bool ok = try_interface_path(flow, id, s);
    tt_CoTaskMemFree(id);
    if (!ok) return E_OUTOFMEMORY;
    return s.empty() ? S_OK : poke_hstring(s.c_str(), out);
}

HRESULT selector(int kind, HSTRING *out)
{
    static const char16_t *const sels[3] = {
        u"System.Devices.InterfaceClassGuid:=\"{E6327CAD-DCEC-4949-AE8A-991E976A79D2}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True",
        u"System.Devices.InterfaceClassGuid:=\"{2EEF81BE-33FA-4800-9670-1CD474972C3F}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True",
        u"System.Devices.InterfaceClassGuid:=\"{E5323777-F976-4F5B-9B55-B94699C46E44}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True",
    };
    return poke_hstring(sels[kind], out);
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
    HRESULT WINAPI get_Id(HSTRING *v) override { if (!tt::com_clear(v)) return E_POINTER; return id_.empty() ? S_OK : poke_hstring(id_.c_str(), v); }
    HRESULT WINAPI get_Role(int *v) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(role_)) ? S_OK : E_POINTER; }
};

/* handler lists per direction; tokens are unique across both */
pthread_mutex_t ev_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::pair<int64_t, tt::ComBox<ITypedEventHandler>>> handlers[2];
int64_t next_token = 1;

/* follows the endpoints' default changes (on src/audio.cpp's notification thread, a Windows thread) */
class Listener final : public tt_wmm::IMMNotificationClient_ {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(i), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMMNotificationClient_)
            return tt_com_qi_publish(out, this) ? S_OK : E_POINTER;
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
        tt::BoxVec<tt::ComBox<ITypedEventHandler>> hs;
        if (!hs.v) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(ev_lock);
            const auto &src = handlers[flow];
            if (!src.empty()) {
                if (!tt::try_vec_grow(*hs.v, src.size())) return E_OUTOFMEMORY;
                for (const auto &h : src) hs.v->push_back(h.second);
            }
        }
        if (hs.v->empty()) return S_OK;
        std::u16string ipath;
        if (!try_interface_path(flow, id, ipath)) return E_OUTOFMEMORY;
        ChangedArgs *args = new (std::nothrow) ChangedArgs(flow, role ? 1 : 0, std::move(ipath));
        if (!args) return E_OUTOFMEMORY;
        tt::UnwindUndo args_u(args, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<ChangedArgs *>(p)->Release();
        });
        for (size_t i = 0; i < hs.v->size(); i++) {
            tt::ComBoxPin<ITypedEventHandler> cur(std::move((*hs.v)[i]));
            if (cur && tt_probe_com_slots(cur.get(), { 3 }, false)) {
                tt::AppCall app;
                cur->Invoke(nullptr, args);
            }
        }
        args_u.end();
        args->Release();
        return S_OK;
    }
    HRESULT WINAPI OnPropertyValueChanged(const WCHAR *, const PROPERTYKEY) override { return S_OK; }
} listener;

static uint8_t g_listen_once = 0;
static WINAPI __attribute__((noinline, cold)) void listen_once_slow()
{
    static bool registered = [] {
        IMMDeviceEnumerator_ *en = enumerator();   /* kept: the registration lives as long as the process */
        return en && en->RegisterEndpointNotificationCallback(&listener) == S_OK;
    }();
    (void)registered;
    __atomic_store_n(&g_listen_once, 1, __ATOMIC_RELEASE);
}
void listen_once()
{
    if (__builtin_expect(__atomic_load_n(&g_listen_once, __ATOMIC_ACQUIRE) == 0, 0))
        listen_once_slow();
}

HRESULT add_handler(int flow, ITypedEventHandler *h, EventRegistrationToken *t)
{
    if (!h || !t) return E_INVALIDARG;
    if (!tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    if (!tt_probe_com_slots(h, { 1, 2, 3 }, false)) return E_POINTER;
    listen_once();
    if (!tt::com_addref_safe(h)) return E_POINTER;
    tt::ComBox<ITypedEventHandler> box = tt::ComBox<ITypedEventHandler>::adopt(h);
    if (!box) return E_OUTOFMEMORY;
    int64_t token = 0;
    bool added = false;
    {
        tt::SysvScopedLock l(ev_lock);
        if (tt::try_vec_grow(handlers[flow], handlers[flow].size() + 1)) {
            token = next_token++;
            handlers[flow].push_back({ token, std::move(box) });
            added = true;
        }
    }
    if (!added) return E_OUTOFMEMORY;
    if (!tt_poke_copy(&t->value, &token, sizeof(token))) {
        tt::ComBox<ITypedEventHandler> drop;
        {
            tt::SysvScopedLock l(ev_lock);
            auto &v = handlers[flow];
            for (size_t i = 0; i < v.size(); i++) if (v[i].first == token) { drop = std::move(v[i].second); v.erase(v.begin() + (long)i); break; }
        }
        return E_POINTER;
    }
    return S_OK;
}
HRESULT remove_handler(int flow, EventRegistrationToken t)
{
    tt::ComBox<ITypedEventHandler> box;
    {
        tt::ScopedLock l(ev_lock);
        auto &v = handlers[flow];
        for (size_t i = 0; i < v.size(); i++) if (v[i].first == t.value) { box = std::move(v[i].second); v.erase(v.begin() + (long)i); break; }
    }
    return S_OK;   /* unknown tokens are ignored, as on Windows */
}

class MediaDeviceFactory final : public tt::IActivationFactory {
public:
    struct Statics final : IMediaDeviceStatics {
        MediaDeviceFactory *o_;
        explicit Statics(MediaDeviceFactory *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override { return o_->QueryInterface(i, out); }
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(i), out, &g)) return E_POINTER;
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) r = static_cast<tt::IActivationFactory *>(this);
        else if (g == IID_IMediaDeviceStatics) r = static_cast<IMediaDeviceStatics *>(&statics);
        else return E_NOINTERFACE;
        return tt_com_qi_publish(out, r) ? S_OK : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IMediaDeviceStatics }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return E_NOTIMPL; }   /* a static class */
} media_device;

HRESULT get_media_device(const GUID &iid, void **out) { return media_device.QueryInterface(iid, out); }

} // namespace

TT_WINRT_CLASS(media_device, u"Windows.Media.Devices.MediaDevice", get_media_device)
