/* mmdevapi.dll and Windows.Media.Devices.MediaDevice: ActivateAudioInterfaceAsync (default-device
 * paths, MediaDevice ids, endpoint ids, bad paths, unsupported interfaces, the completion handler's
 * thread and references, GetActivateResult), DllGetClassObject, MediaDevice's default ids,
 * selectors and change events. Plays nothing: only GetMixFormat on an activated client.
 * "mmdevapi.exe defchange": waits for a DefaultAudioCaptureDeviceChanged event; tests/audio_default.sh
 * changes the default source of a private PipeWire server once mmdev-ready exists. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
#define E_ILLEGAL_METHOD_CALL_ ((HRESULT)0x8000000E)
static const GUID CLSID_ShellLink_ = { 0x00021401, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef __x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics Statics;
typedef __x_ABI_CWindows_CMedia_CDevices_CIDefaultAudioDeviceChangedEventArgs ChangedArgs;
static const WCHAR render_cls[] = L"{e6327cad-dcec-4949-ae8a-991e976a79d2}", capture_cls[] = L"{2eef81be-33fa-4800-9670-1cd474972c3f}";

/* ------------------------------------------------------------------ completion handler */
typedef struct {
    IActivateAudioInterfaceCompletionHandler iface;
    LONG refs;
    HANDLE done;
    DWORD thread;
    IActivateAudioInterfaceAsyncOperation *op;   /* the operation the callback got */
    HRESULT get_hr, result;
    IUnknown *unk;
    HRESULT sta_hr, apt_hr;   /* CoInitializeEx(STA) and CoGetApartmentType in the handler */
    APTTYPE apt;
} Handler;

static HRESULT STDMETHODCALLTYPE h_qi(IActivateAudioInterfaceCompletionHandler *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActivateAudioInterfaceCompletionHandler) || IsEqualIID(iid, &IID_IAgileObject)) {
        *out = This; IActivateAudioInterfaceCompletionHandler_AddRef(This); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h_addref(IActivateAudioInterfaceCompletionHandler *This) { return InterlockedIncrement(&((Handler *)This)->refs); }
static ULONG STDMETHODCALLTYPE h_release(IActivateAudioInterfaceCompletionHandler *This) { return InterlockedDecrement(&((Handler *)This)->refs); }
static HRESULT STDMETHODCALLTYPE h_completed(IActivateAudioInterfaceCompletionHandler *This, IActivateAudioInterfaceAsyncOperation *op)
{
    Handler *h = (Handler *)This;
    h->thread = GetCurrentThreadId();
    h->op = op;
    h->result = 0xdeadbeef; h->unk = (IUnknown *)0x1;
    h->get_hr = IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &h->result, &h->unk);
    APTTYPEQUALIFIER q;
    h->apt_hr = CoGetApartmentType(&h->apt, &q);
    h->sta_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(h->sta_hr)) CoUninitialize();
    SetEvent(h->done);
    return S_OK;
}
static IActivateAudioInterfaceCompletionHandlerVtbl h_vtbl = { h_qi, h_addref, h_release, h_completed };

/* activates iid on path; returns the result HRESULT, *unk the interface (or NULL) */
static HRESULT activate_p(const WCHAR *path, REFIID iid, PROPVARIANT *pv, IUnknown **unk, const char *what)
{
    Handler h = { { &h_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, NULL, E_FAIL, E_FAIL, NULL };
    IActivateAudioInterfaceAsyncOperation *op = (void *)0x1;
    *unk = NULL;
    HRESULT hr = ActivateAudioInterfaceAsync(path, iid, pv, &h.iface, &op);
    CHECK(hr == S_OK && op && op != (void *)0x1, "%s: ActivateAudioInterfaceAsync -> %08lx", what, hr);
    if (hr != S_OK) { CloseHandle(h.done); return hr; }
    CHECK(WaitForSingleObject(h.done, 10000) == WAIT_OBJECT_0, "%s: the completion handler was called", what);
    CHECK(h.thread && h.thread != GetCurrentThreadId(), "%s: the completion runs on a worker thread", what);
    CHECK(h.op == op, "%s: the handler gets the operation the call returned", what);
    CHECK(h.apt_hr == S_OK && h.apt == APTTYPE_MTA && h.sta_hr == RPC_E_CHANGED_MODE,
          "%s: the handler runs in the MTA (apartment %08lx/%d, CoInitializeEx(STA) %08lx)", what, h.apt_hr, h.apt, h.sta_hr);
    CHECK(h.get_hr == S_OK, "%s: GetActivateResult in the handler -> %08lx", what, h.get_hr);
    CHECK(SUCCEEDED(h.result) ? h.unk != NULL : h.unk == NULL, "%s: interface %p for result %08lx", what, h.unk, h.result);
    CHECK(h.refs >= 2, "%s: the operation holds the handler until it is released (refs %ld)", what, h.refs);
    /* after the completion: the same result again, with its own reference */
    HRESULT r2 = 0xdeadbeef; IUnknown *u2 = (IUnknown *)0x1;
    CHECK(IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &r2, &u2) == S_OK && r2 == h.result && u2 == h.unk,
          "%s: GetActivateResult again", what);
    if (u2) IUnknown_Release(u2);
    if (h.unk) *unk = h.unk;
    IActivateAudioInterfaceAsyncOperation_Release(op);
    /* the work item drops its reference just after the handler returns */
    for (int i = 0; i < 200 && h.refs != 1; i++) Sleep(10);
    CHECK(h.refs == 1, "%s: releasing the operation releases the handler (refs %ld)", what, h.refs);
    CloseHandle(h.done);
    return h.result;
}

#define activate(p, i, u, w) activate_p(p, i, NULL, u, w)

static WCHAR *default_endpoint_id(EDataFlow flow)
{
    IMMDeviceEnumerator *en; IMMDevice *d; WCHAR *id = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK) return NULL;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, flow, eConsole, &d) == S_OK) { IMMDevice_GetId(d, &id); IMMDevice_Release(d); }
    IMMDeviceEnumerator_Release(en);
    return id;
}

static void test_activate(Statics *st)
{
    Handler h = { { &h_vtbl }, 1, NULL };
    IActivateAudioInterfaceAsyncOperation *op = (void *)0x1;
    WCHAR path[512];
    IUnknown *unk;
    HRESULT hr;

    /* misuse: NULL arguments fail at once, no completion */
    hr = ActivateAudioInterfaceAsync(NULL, &IID_IAudioClient, NULL, &h.iface, &op);
    CHECK(hr == E_POINTER && !op, "NULL path -> %08lx, op %p", hr, op);
    op = (void *)0x1;
    hr = ActivateAudioInterfaceAsync(render_cls, &IID_IAudioClient, NULL, NULL, &op);
    CHECK(hr == E_POINTER && !op, "NULL handler -> %08lx, op %p", hr, op);
    hr = ActivateAudioInterfaceAsync(render_cls, &IID_IAudioClient, NULL, &h.iface, NULL);
    CHECK(hr == E_POINTER, "NULL operation pointer -> %08lx", hr);
    CHECK(h.refs == 1, "failed calls keep no handler reference (refs %ld)", h.refs);

    /* the default render device (StringFromIID's upper case works as well as lower case) */
    WCHAR *rid = default_endpoint_id(eRender);
    CHECK(rid != NULL, "a default render endpoint (the null endpoint without a server)");
    StringFromGUID2(&DEVINTERFACE_AUDIO_RENDER, path, 64);
    hr = activate(path, &IID_IAudioClient, &unk, "default render");
    CHECK(hr == S_OK && unk, "default render: IAudioClient -> %08lx", hr);
    if (unk) {
        IAudioClient *ac; WAVEFORMATEX *wf = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IAudioClient, (void **)&ac) == S_OK, "the result is an IAudioClient");
        CHECK(IAudioClient_GetMixFormat(ac, &wf) == S_OK && wf && wf->nChannels, "GetMixFormat on the activated client");
        CoTaskMemFree(wf);
        IAudioClient_Release(ac);
        IUnknown_Release(unk);
    }
    hr = activate(render_cls, &IID_IAudioClient3, &unk, "default render, IAudioClient3");
    CHECK(hr == S_OK && unk, "IAudioClient3 -> %08lx", hr);
    if (unk) IUnknown_Release(unk);

    /* activation parameters: copied (the program's PROPVARIANT may be gone when the activation runs) */
    {
        struct { DWORD type, flags; DWORD pid; DWORD mode; } acp = { 0 /* AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT */ };
        PROPVARIANT pv; PropVariantInit(&pv);
        pv.vt = VT_BLOB; pv.blob.cbSize = sizeof acp; pv.blob.pBlobData = (BYTE *)&acp;
        hr = activate_p(render_cls, &IID_IAudioClient, &pv, &unk, "blob parameters");
        CHECK(hr == S_OK && unk, "a parameter blob -> %08lx", hr);
        if (unk) IUnknown_Release(unk);
        pv.blob.cbSize = 0;   /* an empty blob: nothing is copied or freed (bug: its pointer was freed) */
        hr = activate_p(render_cls, &IID_IAudioClient, &pv, &unk, "empty blob");
        CHECK(hr == S_OK && unk, "an empty blob -> %08lx", hr);
        if (unk) IUnknown_Release(unk);
        pv.blob.cbSize = 16; pv.blob.pBlobData = NULL;
        op = (void *)0x1;
        hr = ActivateAudioInterfaceAsync(render_cls, &IID_IAudioClient, &pv, &h.iface, &op);
        CHECK(hr == E_POINTER && !op && h.refs == 1, "a blob without data -> %08lx", hr);
    }

    /* the async operation is agile, like Windows' */
    {
        Handler h2 = { { &h_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
        IActivateAudioInterfaceAsyncOperation *op2 = NULL; IUnknown *ag = NULL;
        HRESULT r = 0; IUnknown *u = (IUnknown *)0x1;
        hr = ActivateAudioInterfaceAsync(render_cls, &IID_IAudioClient, NULL, &h2.iface, &op2);
        CHECK(hr == S_OK && op2, "ActivateAudioInterfaceAsync -> %08lx", hr);
        if (op2) {
            /* before the completion: E_ILLEGAL_METHOD_CALL (racy: the worker may already be done) */
            hr = IActivateAudioInterfaceAsyncOperation_GetActivateResult(op2, &r, &u);
            CHECK(hr == E_ILLEGAL_METHOD_CALL_ || hr == S_OK, "GetActivateResult before the completion -> %08lx", hr);
            if (hr == S_OK && u) IUnknown_Release(u);
            if (hr == E_ILLEGAL_METHOD_CALL_) CHECK(u == (IUnknown *)0x1, "outputs untouched before the completion");
            CHECK(IActivateAudioInterfaceAsyncOperation_GetActivateResult(op2, NULL, &u) == E_POINTER, "GetActivateResult(NULL hr)");
            CHECK(IActivateAudioInterfaceAsyncOperation_GetActivateResult(op2, &r, NULL) == E_POINTER, "GetActivateResult(NULL iface)");
            CHECK(IActivateAudioInterfaceAsyncOperation_QueryInterface(op2, &IID_IAgileObject, (void **)&ag) == S_OK && ag, "operation is agile");
            if (ag) IUnknown_Release(ag);
            WaitForSingleObject(h2.done, 10000);
            if (h2.unk) IUnknown_Release(h2.unk);
            Sleep(50);
            IActivateAudioInterfaceAsyncOperation_Release(op2);
        }
        CloseHandle(h2.done);
    }

    /* MediaDevice's id (a device interface path) and a bare endpoint id name the same endpoint */
    HSTRING hs = NULL;
    hr = st->lpVtbl->GetDefaultAudioRenderId(st, 0, &hs);
    CHECK(hr == S_OK && hs, "GetDefaultAudioRenderId -> %08lx", hr);
    if (hs) {
        hr = activate(WindowsGetStringRawBuffer(hs, NULL), &IID_IAudioClient, &unk, "MediaDevice render id");
        CHECK(hr == S_OK && unk, "MediaDevice id: IAudioClient -> %08lx", hr);
        if (unk) IUnknown_Release(unk);
        WindowsDeleteString(hs);
    }
    if (rid) {
        hr = activate(rid, &IID_IAudioClient, &unk, "endpoint id");
        CHECK(hr == S_OK && unk, "endpoint id: IAudioClient -> %08lx", hr);
        if (unk) IUnknown_Release(unk);
        /* the right endpoint id with the capture interface class: not a path of this endpoint */
        swprintf(path, 512, L"\\\\?\\SWD#MMDEVAPI#%ls#%ls", rid, capture_cls);
        hr = activate(path, &IID_IAudioClient, &unk, "render id, capture class");
        CHECK(hr == E_INVALIDARG && !unk, "render endpoint with the capture interface class -> %08lx", hr);
        swprintf(path, 512, L"\\\\?\\SWD#MMDEVAPI#%ls", rid);
        hr = activate(path, &IID_IAudioClient, &unk, "path without interface class");
        CHECK(hr == E_INVALIDARG && !unk, "path without its interface class -> %08lx", hr);
    }

    /* an endpoint that does not exist, a string that is no path, process loopback, an interface
     * IMMDevice::Activate does not serve */
    swprintf(path, 512, L"\\\\?\\SWD#MMDEVAPI#{0.0.0.00000000}.{00000000-0000-0000-0000-000000000001}#%ls", render_cls);
    hr = activate(path, &IID_IAudioClient, &unk, "missing endpoint");
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && !unk, "missing endpoint -> %08lx", hr);
    hr = activate(L"not a device", &IID_IAudioClient, &unk, "garbage path");
    CHECK(hr == E_INVALIDARG && !unk, "garbage path -> %08lx", hr);
    hr = activate(L"", &IID_IAudioClient, &unk, "empty path");
    CHECK(FAILED(hr) && !unk, "empty path -> %08lx", hr);
    hr = activate(L"VAD\\Process_Loopback", &IID_IAudioClient, &unk, "process loopback");
    CHECK(hr == E_NOTIMPL && !unk, "process loopback (not implemented) -> %08lx", hr);
    hr = activate(render_cls, &IID_IMMDevice, &unk, "unsupported interface");
    CHECK(hr == E_NOINTERFACE && !unk, "IMMDevice through Activate -> %08lx", hr);

    /* the default capture device: what the enumerator says (none without a server: not found) */
    WCHAR *cid = default_endpoint_id(eCapture);
    hr = activate(capture_cls, &IID_IAudioClient, &unk, "default capture");
    CHECK(cid ? hr == S_OK && unk : hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && !unk, "default capture -> %08lx (endpoint %ls)", hr, cid ? cid : L"none");
    if (unk) IUnknown_Release(unk);
    CoTaskMemFree(cid);
    CoTaskMemFree(rid);
}

static HRESULT STDMETHODCALLTYPE fake_qi(IClassFactory *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fake_ref(IClassFactory *This) { return 2; }
static HRESULT STDMETHODCALLTYPE fake_create(IClassFactory *This, IUnknown *outer, REFIID iid, void **out) { *out = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE fake_lock(IClassFactory *This, BOOL l) { return S_OK; }
static IClassFactoryVtbl fake_cf_vtbl = { fake_qi, fake_ref, fake_ref, fake_create, fake_lock };

static void test_dll(void)
{
    HMODULE m = LoadLibraryA("mmdevapi.dll");
    CHECK(m != NULL, "mmdevapi.dll loads");
    if (!m) return;
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(m, "DllGetClassObject");
    CHECK(gco && GetProcAddress(m, "ActivateAudioInterfaceAsync") && GetProcAddress(m, "DllCanUnloadNow"), "exports");
    if (!gco) return;
    IClassFactory *cf = (void *)0x1; IMMDeviceEnumerator *en = NULL;
    HRESULT hr = gco(&CLSID_MMDeviceEnumerator, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "DllGetClassObject(MMDeviceEnumerator) -> %08lx", hr);
    if (hr == S_OK) {
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en, "the factory creates an enumerator");
        if (en) IMMDeviceEnumerator_Release(en);
        IClassFactory_Release(cf);
    }
    /* a class object the program registered does not replace mmdevapi's own factory */
    DWORD cookie = 0;
    IClassFactory fake = { &fake_cf_vtbl };
    hr = CoRegisterClassObject(&CLSID_MMDeviceEnumerator, (IUnknown *)&fake, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(MMDeviceEnumerator) -> %08lx", hr);
    cf = NULL;
    hr = gco(&CLSID_MMDeviceEnumerator, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf && cf != &fake, "DllGetClassObject ignores the registered class object (%p)", cf);
    if (cf && cf != &fake) IClassFactory_Release(cf);
    if (cookie) CoRevokeClassObject(cookie);
    cf = (void *)0x1;
    hr = gco(&CLSID_ShellLink_, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && !cf, "a class mmdevapi does not serve -> %08lx", hr);
    CHECK(gco(&CLSID_MMDeviceEnumerator, &IID_IClassFactory, NULL) == E_POINTER, "DllGetClassObject(NULL out)");
}

/* ------------------------------------------------------------------ MediaDevice */
typedef struct EvHandler EvHandler;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(EvHandler *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(EvHandler *);
    ULONG (STDMETHODCALLTYPE *Release)(EvHandler *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(EvHandler *, IInspectable *sender, ChangedArgs *args);
} EvHandlerVtbl;
struct EvHandler { EvHandlerVtbl *vtbl; LONG refs; HANDLE ev; Statics *st; int calls, good; };
static HRESULT STDMETHODCALLTYPE ev_qi(EvHandler *This, REFIID iid, void **out) { *out = This; This->vtbl->AddRef(This); return S_OK; }
static ULONG STDMETHODCALLTYPE ev_addref(EvHandler *This) { return InterlockedIncrement(&This->refs); }
static ULONG STDMETHODCALLTYPE ev_release(EvHandler *This) { return InterlockedDecrement(&This->refs); }
static HRESULT STDMETHODCALLTYPE ev_invoke(EvHandler *This, IInspectable *sender, ChangedArgs *args)
{
    HSTRING id = NULL, now = NULL, cls = NULL;
    __x_ABI_CWindows_CMedia_CDevices_CAudioDeviceRole role = -1;
    This->calls++;
    if (!args || args->lpVtbl->get_Id(args, &id) != S_OK || args->lpVtbl->get_Role(args, &role) != S_OK) return S_OK;
    args->lpVtbl->GetRuntimeClassName(args, &cls);
    This->st->lpVtbl->GetDefaultAudioCaptureId(This->st, role, &now);
    /* the event carries the new default's id, as MediaDevice reports it now */
    if (role == 0 && id && !wcscmp(WindowsGetStringRawBuffer(id, NULL), WindowsGetStringRawBuffer(now, NULL)) &&
        !wcscmp(WindowsGetStringRawBuffer(cls, NULL), L"Windows.Media.Devices.DefaultAudioCaptureDeviceChangedEventArgs") && !sender)
        This->good = 1, SetEvent(This->ev);
    WindowsDeleteString(id); WindowsDeleteString(now); WindowsDeleteString(cls);
    return S_OK;
}
static EvHandlerVtbl ev_vtbl = { ev_qi, ev_addref, ev_release, ev_invoke };

static void check_id(Statics *st, int capture, int role)
{
    HSTRING hs = (HSTRING)0x1;
    HRESULT hr = capture ? st->lpVtbl->GetDefaultAudioCaptureId(st, role, &hs) : st->lpVtbl->GetDefaultAudioRenderId(st, role, &hs);
    WCHAR *id = default_endpoint_id(capture ? eCapture : eRender), want[512] = L"";
    if (id) swprintf(want, 512, L"\\\\?\\SWD#MMDEVAPI#%ls#%ls", id, capture ? capture_cls : render_cls);
    CHECK(hr == S_OK, "GetDefaultAudio%sId(%d) -> %08lx", capture ? "Capture" : "Render", role, hr);
    /* no default endpoint: an empty string */
    CHECK(hr != S_OK || !wcscmp(WindowsGetStringRawBuffer(hs, NULL), want), "GetDefaultAudio%sId(%d) = '%ls', want '%ls'",
          capture ? "Capture" : "Render", role, hr == S_OK ? WindowsGetStringRawBuffer(hs, NULL) : L"", want);
    if (hr == S_OK) WindowsDeleteString(hs);
    CoTaskMemFree(id);
}

static Statics *get_statics(void)
{
    static const WCHAR name[] = L"Windows.Media.Devices.MediaDevice";
    HSTRING cls; Statics *st = NULL; IActivationFactory *f = NULL;
    WindowsCreateString(name, wcslen(name), &cls);
    HRESULT hr = RoGetActivationFactory(cls, &IID___x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics, (void **)&st);
    CHECK(hr == S_OK && st, "RoGetActivationFactory(MediaDevice, IMediaDeviceStatics) -> %08lx", hr);
    hr = RoGetActivationFactory(cls, &IID_IActivationFactory, (void **)&f);
    CHECK(hr == S_OK && f, "RoGetActivationFactory(MediaDevice, IActivationFactory) -> %08lx", hr);
    if (f) {
        IInspectable *inst = (void *)0x1;
        CHECK(IActivationFactory_ActivateInstance(f, &inst) == E_NOTIMPL && !inst, "MediaDevice is a static class");
        IActivationFactory_Release(f);
    }
    WindowsDeleteString(cls);
    return st;
}

static void test_media_device(Statics *st)
{
    HSTRING hs = (HSTRING)0x1;
    HRESULT hr;

    check_id(st, 0, 0); check_id(st, 0, 1); check_id(st, 1, 0); check_id(st, 1, 1);
    hr = st->lpVtbl->GetDefaultAudioRenderId(st, 2, &hs);
    CHECK(hr == E_INVALIDARG && !hs, "GetDefaultAudioRenderId(role 2) -> %08lx", hr);
    hs = (HSTRING)0x1;
    hr = st->lpVtbl->GetDefaultAudioCaptureId(st, -1, &hs);
    CHECK(hr == E_INVALIDARG && !hs, "GetDefaultAudioCaptureId(role -1) -> %08lx", hr);
    CHECK(st->lpVtbl->GetDefaultAudioRenderId(st, 0, NULL) == E_POINTER, "GetDefaultAudioRenderId(NULL)");

    /* AQS selectors for DeviceInformation.FindAllAsync */
    static const struct { int k; const WCHAR *want; } sel[] = {
        { 0, L"System.Devices.InterfaceClassGuid:=\"{E6327CAD-DCEC-4949-AE8A-991E976A79D2}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True" },
        { 1, L"System.Devices.InterfaceClassGuid:=\"{2EEF81BE-33FA-4800-9670-1CD474972C3F}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True" },
        { 2, L"System.Devices.InterfaceClassGuid:=\"{E5323777-F976-4F5B-9B55-B94699C46E44}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True" },
    };
    for (int i = 0; i < 3; i++) {
        hs = NULL;
        hr = sel[i].k == 0 ? st->lpVtbl->GetAudioRenderSelector(st, &hs) : sel[i].k == 1 ? st->lpVtbl->GetAudioCaptureSelector(st, &hs)
                                                                         : st->lpVtbl->GetVideoCaptureSelector(st, &hs);
        CHECK(hr == S_OK && hs && !wcscmp(WindowsGetStringRawBuffer(hs, NULL), sel[i].want), "selector %d: %08lx '%ls'", i, hr,
              hs ? WindowsGetStringRawBuffer(hs, NULL) : L"");
        WindowsDeleteString(hs);
    }
    CHECK(st->lpVtbl->GetAudioRenderSelector(st, NULL) == E_POINTER, "GetAudioRenderSelector(NULL)");

    /* events: tokens, references, misuse */
    EvHandler eh = { &ev_vtbl, 1, NULL, st };
    EventRegistrationToken t1 = { 0 }, t2 = { 0 };
    hr = st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&eh, &t1);
    CHECK(hr == S_OK && t1.value, "add_DefaultAudioRenderDeviceChanged -> %08lx", hr);
    hr = st->lpVtbl->add_DefaultAudioCaptureDeviceChanged(st, (void *)&eh, &t2);
    CHECK(hr == S_OK && t2.value && t2.value != t1.value, "add_DefaultAudioCaptureDeviceChanged -> %08lx, distinct tokens", hr);
    CHECK(eh.refs == 3, "each registration holds the handler (refs %ld)", eh.refs);
    CHECK(st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, NULL, &t1) == E_INVALIDARG, "add with a NULL handler");
    CHECK(st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&eh, NULL) == E_INVALIDARG, "add with a NULL token");
    CHECK(eh.refs == 3, "failed adds keep no reference (refs %ld)", eh.refs);
    /* a token of the other event removes nothing */
    CHECK(st->lpVtbl->remove_DefaultAudioCaptureDeviceChanged(st, t1) == S_OK && eh.refs == 3, "removing another event's token");
    CHECK(st->lpVtbl->remove_DefaultAudioRenderDeviceChanged(st, t1) == S_OK && eh.refs == 2, "remove render handler");
    CHECK(st->lpVtbl->remove_DefaultAudioRenderDeviceChanged(st, t1) == S_OK && eh.refs == 2, "removing twice is ignored");
    CHECK(st->lpVtbl->remove_DefaultAudioCaptureDeviceChanged(st, t2) == S_OK && eh.refs == 1, "remove capture handler");
}

/* waits for the default source to change (tests/audio_default.sh changes it) */
static void test_default_change(Statics *st)
{
    EvHandler eh = { &ev_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), st };
    EventRegistrationToken t;
    CHECK(st->lpVtbl->add_DefaultAudioCaptureDeviceChanged(st, (void *)&eh, &t) == S_OK, "add capture handler");
    CloseHandle(CreateFileA("mmdev-ready", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CHECK(WaitForSingleObject(eh.ev, 15000) == WAIT_OBJECT_0 && eh.good, "DefaultAudioCaptureDeviceChanged with the new default's id (%d calls)", eh.calls);
    st->lpVtbl->remove_DefaultAudioCaptureDeviceChanged(st, t);
    CloseHandle(eh.ev);
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Statics *st = get_statics();
    if (!st) { printf("no MediaDevice\n"); return 1; }
    if (argc > 1 && !strcmp(argv[1], "defchange")) {
        test_default_change(st);
        printf(ok ? "MMDEVAPI DEFCHANGE OK\n" : "MMDEVAPI DEFCHANGE FAILED\n");
        return !ok;
    }
    test_dll();
    test_activate(st);
    test_media_device(st);
    st->lpVtbl->Release(st);
    printf(ok ? "MMDEVAPI OK\n" : "MMDEVAPI FAILED\n");
    return !ok;
}
