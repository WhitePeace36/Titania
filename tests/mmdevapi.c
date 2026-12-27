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
#include <audiopolicy.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <mmddk.h>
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

    /* misuse: NULL path/handler -> E_INVALIDARG, NULL op_out -> E_POINTER (Win11 26100, sweep120_win26100_{x64,x86}.tsv) */
    hr = ActivateAudioInterfaceAsync(NULL, &IID_IAudioClient, NULL, &h.iface, &op);
    CHECK(hr == E_INVALIDARG && !op, "NULL path -> %08lx, op %p", hr, op);
    op = (void *)0x1;
    hr = ActivateAudioInterfaceAsync(render_cls, &IID_IAudioClient, NULL, NULL, &op);
    CHECK(hr == E_INVALIDARG && !op, "NULL handler -> %08lx, op %p", hr, op);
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
        /* Windows ActivateAudioInterfaceAsync rejects bare endpoint IDs with ERROR_FILE_NOT_FOUND */
        hr = activate(rid, &IID_IAudioClient, &unk, "bare endpoint id");
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !unk, "bare endpoint id -> %08lx", hr);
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
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !unk, "garbage path -> %08lx", hr);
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
    FARPROC act_name = GetProcAddress(m, "ActivateAudioInterfaceAsync");
    FARPROC act_ord = GetProcAddress(m, MAKEINTRESOURCEA(17));
    CHECK(gco && act_name && act_ord && act_ord == act_name && GetProcAddress(m, "DllCanUnloadNow"),
          "exports + ordinal #17");
    if (act_ord) {
        /* Calling via ordinal #17 (delay-loaded by Chromium/CEF/xaudio2_9redist) behaves identically */
        typedef HRESULT (WINAPI *fn_act)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);
        CHECK(((fn_act)act_ord)(NULL, &IID_IAudioClient, NULL, NULL, NULL) == E_INVALIDARG ||
              ((fn_act)act_ord)(NULL, &IID_IAudioClient, NULL, NULL, NULL) == E_POINTER, "ordinal #17 callable");
    }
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


/* ------------------------------------------------------------------ IMMDeviceActivator */
static void test_device_activator(void)
{
    IMMDeviceEnumerator *en = NULL; IMMDevice *d = NULL; IMMDeviceActivator *act = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK, "enumerator");
    if (!en) return;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK, "default render endpoint");
    if (!d) { IMMDeviceEnumerator_Release(en); return; }
    CHECK(IMMDevice_QueryInterface(d, &IID_IMMDeviceActivator, (void **)&act) == S_OK && act, "IMMDevice -> IMMDeviceActivator");
    if (act) {
        IAudioClient *ac = (void *)1;
        CHECK(IMMDeviceActivator_Activate(act, &IID_IAudioClient, d, NULL, (void **)&ac) == S_OK && ac, "activator: IAudioClient");
        if (ac && ac != (void *)1) {
            WAVEFORMATEX *mix = NULL;
            CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "activated client works");
            CoTaskMemFree(mix);
            IAudioClient_Release(ac);
        }
        void *o = (void *)1;
        CHECK(IMMDeviceActivator_Activate(act, &IID_IAudioClient, NULL, NULL, &o) == E_POINTER && !o, "activator: no device -> E_POINTER, out cleared");
        CHECK(IMMDeviceActivator_Activate(act, &IID_IAudioClient, d, NULL, NULL) == E_POINTER, "activator: no out -> E_POINTER");
        o = (void *)1;
        CHECK(IMMDeviceActivator_Activate(act, &CLSID_ShellLink_, d, NULL, &o) == E_NOINTERFACE && !o, "activator: unknown interface -> E_NOINTERFACE");
        /* COM identity (review 213 L4: the activator answered only itself, its IUnknown was not the
         * device's and it could not get back to IMMDevice): a tear-off of the device */
        IUnknown *u = NULL, *du = NULL;
        IMMDevice *back = NULL;
        IMMDeviceActivator *act2 = NULL;
        CHECK(IMMDeviceActivator_QueryInterface(act, &IID_IUnknown, (void **)&u) == S_OK && u, "activator: IUnknown");
        CHECK(IMMDevice_QueryInterface(d, &IID_IUnknown, (void **)&du) == S_OK && du == u, "activator: IUnknown is the device's");
        CHECK(IMMDeviceActivator_QueryInterface(act, &IID_IMMDevice, (void **)&back) == S_OK && back == d, "activator -> IMMDevice: the same device");
        CHECK(IMMDeviceActivator_QueryInterface(act, &IID_IMMDeviceActivator, (void **)&act2) == S_OK && act2 == act, "activator -> itself");
        void *none = (void *)1;
        CHECK(IMMDeviceActivator_QueryInterface(act, &IID_IAudioClient, &none) == E_NOINTERFACE && !none, "activator: no IAudioClient by QI");
        if (u) IUnknown_Release(u);
        if (du) IUnknown_Release(du);
        if (back) IMMDevice_Release(back);
        if (act2) IMMDeviceActivator_Release(act2);
        IMMDeviceActivator_Release(act);
    }
    IMMDevice_Release(d);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ winmm driver entry points */
typedef LRESULT (WINAPI *driverproc_fn)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM);
typedef DWORD (WINAPI *drvmsg_fn)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef struct { HMIDI hMidi; DWORD_PTR dwCallback, dwInstance, dnDevNode; DWORD cIds; } MIDIOPENDESC_;
static UINT drv_msgs[8]; static HMIDI drv_cb_h[8]; static DWORD_PTR drv_cb_inst[8], drv_cb_p1[8]; static int drv_ncb;
static void CALLBACK drv_cb(HMIDI h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    if (drv_ncb < 8) { drv_msgs[drv_ncb] = msg; drv_cb_h[drv_ncb] = h; drv_cb_inst[drv_ncb] = inst; drv_cb_p1[drv_ncb] = p1; drv_ncb++; }
}
static void test_driver(void)
{
    HMODULE m = LoadLibraryA("mmdevapi.dll");
    driverproc_fn dp = (driverproc_fn)GetProcAddress(m, "DriverProc");
    drvmsg_fn aux = (drvmsg_fn)GetProcAddress(m, "auxMessage"), mid = (drvmsg_fn)GetProcAddress(m, "midMessage"),
              mod = (drvmsg_fn)GetProcAddress(m, "modMessage");
    CHECK(dp && aux && mid && mod, "mmdevapi exports DriverProc, auxMessage, midMessage, modMessage");
    if (!dp || !aux || !mid || !mod) return;
    CHECK(dp(0, 0, DRV_LOAD, 0, 0) == 1 && dp(0, 0, DRV_OPEN, 0, 0) == 1 && dp(0, 0, DRV_CLOSE, 0, 0) == 1 && dp(0, 0, DRV_FREE, 0, 0) == 1,
          "DriverProc: load/open/close/free");
    CHECK(dp(0, 0, DRV_ENABLE, 0, 0) == 1 && dp(0, 0, DRV_INSTALL, 0, 0) == 1 && dp(0, 0, DRV_REMOVE, 0, 0) == 1, "DriverProc: enable/install/remove");
    CHECK(dp(0, 0, DRV_USER, 0, 0) == 0 && dp(0, 0, 0, 0, 0) == 0, "DriverProc: other messages -> 0 (DefDriverProc)");

    CHECK(aux(0, DRVM_INIT, 0, 0, 0) == MMSYSERR_NOERROR && aux(0, DRVM_EXIT, 0, 0, 0) == MMSYSERR_NOERROR, "auxMessage: DRVM_INIT/EXIT");
    CHECK(aux(0, AUXDM_GETNUMDEVS, 0, 0, 0) == 0, "auxMessage: no auxiliary devices");
    AUXCAPSW ac;
    CHECK(aux(0, AUXDM_GETDEVCAPS, 0, (DWORD_PTR)&ac, sizeof ac) == MMSYSERR_BADDEVICEID, "auxMessage: GETDEVCAPS -> BADDEVICEID");
    CHECK(aux(0, 0x7777, 0, 0, 0) == MMSYSERR_NOTSUPPORTED, "auxMessage: unknown -> NOTSUPPORTED");

    CHECK(mid(0, DRVM_INIT, 0, 0, 0) == MMSYSERR_NOERROR, "midMessage: DRVM_INIT");
    CHECK(mid(0, MIDM_GETNUMDEVS, 0, 0, 0) == 0, "midMessage: no MIDI inputs (midiInGetNumDevs %u)", midiInGetNumDevs());
    DWORD_PTR inst = 0;
    MIDIOPENDESC_ desc = { (HMIDI)0x1234, (DWORD_PTR)drv_cb, 0x5678, 0, 0 };
    CHECK(mid(0, MIDM_OPEN, (DWORD_PTR)&inst, (DWORD_PTR)&desc, CALLBACK_FUNCTION) == MMSYSERR_BADDEVICEID && !inst, "midMessage: OPEN -> BADDEVICEID");
    CHECK(mid(0, 0x7777, 0, 0, 0) == MMSYSERR_NOTSUPPORTED, "midMessage: unknown -> NOTSUPPORTED");

    UINT n = midiOutGetNumDevs();
    CHECK(mod(0, DRVM_INIT, 0, 0, 0) == MMSYSERR_NOERROR, "modMessage: DRVM_INIT");
    CHECK(mod(0, MODM_GETNUMDEVS, 0, 0, 0) == n && n > 0, "modMessage: GETNUMDEVS %u (midiOutGetNumDevs %u)", (UINT)mod(0, MODM_GETNUMDEVS, 0, 0, 0), n);
    MIDIOUTCAPSW c1, c2;
    memset(&c1, 0, sizeof c1); memset(&c2, 0, sizeof c2);
    CHECK(mod(0, MODM_GETDEVCAPS, 0, (DWORD_PTR)&c1, sizeof c1) == MMSYSERR_NOERROR && midiOutGetDevCapsW(0, &c2, sizeof c2) == MMSYSERR_NOERROR &&
          !wcscmp(c1.szPname, c2.szPname) && c1.wTechnology == c2.wTechnology, "modMessage: GETDEVCAPS = midiOutGetDevCaps");
    CHECK(mod(n, MODM_GETDEVCAPS, 0, (DWORD_PTR)&c1, sizeof c1) == MMSYSERR_BADDEVICEID, "modMessage: GETDEVCAPS of no device");
    CHECK(mod(n, MODM_OPEN, (DWORD_PTR)&inst, (DWORD_PTR)&desc, CALLBACK_FUNCTION) == MMSYSERR_BADDEVICEID && !inst, "modMessage: OPEN of no device");
    CHECK(mod(0, MODM_OPEN, 0, (DWORD_PTR)&desc, CALLBACK_FUNCTION) == MMSYSERR_INVALPARAM, "modMessage: OPEN without instance word");
    CHECK(mod(0, MODM_DATA, 0, 0x403C90, 0) == MMSYSERR_INVALHANDLE, "modMessage: DATA without an open device");
    CHECK(mod(0, MODM_DATA, (DWORD_PTR)&desc, 0x403C90, 0) == MMSYSERR_INVALHANDLE, "modMessage: DATA with a foreign instance word");
    drv_ncb = 0;
    CHECK(mod(0, MODM_OPEN, (DWORD_PTR)&inst, (DWORD_PTR)&desc, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && inst, "modMessage: OPEN");
    CHECK(drv_ncb == 1 && drv_msgs[0] == MOM_OPEN && drv_cb_h[0] == (HMIDI)0x1234 && drv_cb_inst[0] == 0x5678,
          "modMessage: MOM_OPEN to the desc's callback with its handle and instance (%d callbacks)", drv_ncb);
    CHECK(mod(0, MODM_PREPARE, inst, 0, 0) == MMSYSERR_NOTSUPPORTED, "modMessage: PREPARE left to winmm");
    CHECK(mod(0, MODM_DATA, inst, 0x403C90, 0) == MMSYSERR_NOERROR, "modMessage: DATA (note on)");
    BYTE sysex[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
    MIDIHDR hdr; memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)sysex; hdr.dwBufferLength = sizeof sysex; hdr.dwFlags = MHDR_PREPARED;   /* as winmm's default prepare */
    CHECK(mod(0, MODM_LONGDATA, inst, (DWORD_PTR)&hdr, sizeof hdr) == MMSYSERR_NOERROR && (hdr.dwFlags & MHDR_DONE), "modMessage: LONGDATA");
    CHECK(drv_ncb == 2 && drv_msgs[1] == MOM_DONE && drv_cb_p1[1] == (DWORD_PTR)&hdr, "modMessage: MOM_DONE with the header");
    CHECK(mod(0, MODM_RESET, inst, 0, 0) == MMSYSERR_NOERROR, "modMessage: RESET");
    CHECK(mod(0, MODM_CLOSE, inst, 0, 0) == MMSYSERR_NOERROR, "modMessage: CLOSE");
    CHECK(drv_ncb >= 3 && drv_msgs[drv_ncb - 1] == MOM_CLOSE && drv_cb_h[drv_ncb - 1] == (HMIDI)0x1234, "modMessage: MOM_CLOSE");
    CHECK(mod(0, 0x7777, 0, 0, 0) == MMSYSERR_NOTSUPPORTED, "modMessage: unknown -> NOTSUPPORTED");
}

/* ------------------------------------------------------------------ ksuser: no kernel-streaming objects */
typedef DWORD (WINAPI *kscreate3_fn)(HANDLE, void *, HANDLE *);
typedef DWORD (WINAPI *kscreate4_fn)(HANDLE, void *, ACCESS_MASK, HANDLE *);
typedef HRESULT (WINAPI *kscreate4hr_fn)(HANDLE, void *, ACCESS_MASK, HANDLE *);
static void test_ksuser(void)
{
    HMODULE m = LoadLibraryA("ksuser.dll");
    CHECK(m != NULL, "ksuser.dll loads");
    if (!m) return;
    kscreate4_fn pin = (kscreate4_fn)GetProcAddress(m, "KsCreatePin"), node = (kscreate4_fn)GetProcAddress(m, "KsCreateTopologyNode");
    kscreate3_fn alloc = (kscreate3_fn)GetProcAddress(m, "KsCreateAllocator"), clock = (kscreate3_fn)GetProcAddress(m, "KsCreateClock");
    kscreate4hr_fn pin2 = (kscreate4hr_fn)GetProcAddress(m, "KsCreatePin2");
    CHECK(pin && node && alloc && clock && pin2, "ksuser exports");
    if (!pin || !node || !alloc || !clock || !pin2) return;
    BYTE params[128] = { 0 };
    HANDLE out = (HANDLE)0x99;
    WCHAR path[MAX_PATH];
    GetModuleFileNameW(NULL, path, MAX_PATH);
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE, "open a file");
    SetLastError(0xbeef);
    CHECK(pin(NULL, params, GENERIC_READ, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreatePin: NULL filter");
    CHECK(pin(INVALID_HANDLE_VALUE, params, GENERIC_READ, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreatePin: INVALID_HANDLE_VALUE");
    CHECK(pin((HANDLE)0x7ff0, params, GENERIC_READ, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreatePin: closed handle");
    CHECK(pin(ev, params, GENERIC_READ, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreatePin: an event is no filter");
    /* review 213 L6: a disk file is no device; the file system resolves "{GUID}\..." below it */
    CHECK(pin(file, params, GENERIC_READ, &out) == ERROR_PATH_NOT_FOUND && out == (HANDLE)0x99, "KsCreatePin: a plain file -> ERROR_PATH_NOT_FOUND");
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, NULL, 0), "CreatePipe");
    CHECK(pin(rd, params, GENERIC_READ, &out) == ERROR_INVALID_FUNCTION && out == (HANDLE)0x99, "KsCreatePin: a pipe does not stream");
    CloseHandle(rd); CloseHandle(wr);
    /* Win11 26100: KsCreatePin with NULL params raises STATUS_ACCESS_VIOLATION (pinned in wave_1193). */
    CHECK(pin(file, params, GENERIC_READ, NULL) == ERROR_INVALID_PARAMETER, "KsCreatePin: no out handle");
    CHECK(GetLastError() == 0xbeef, "the last error stays (%lu)", GetLastError());
    CHECK(alloc(file, params, &out) == ERROR_PATH_NOT_FOUND && alloc(NULL, params, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreateAllocator");
    CHECK(clock(file, params, &out) == ERROR_PATH_NOT_FOUND && clock(ev, params, &out) == ERROR_INVALID_HANDLE && out == (HANDLE)0x99, "KsCreateClock");
    CHECK(node(file, params, GENERIC_READ, &out) == ERROR_PATH_NOT_FOUND && node(NULL, params, GENERIC_READ, &out) == ERROR_INVALID_HANDLE, "KsCreateTopologyNode");
    CHECK(pin2(file, params, GENERIC_READ, &out) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) && pin2(NULL, params, 0, &out) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE),
          "KsCreatePin2: HRESULTs");
    CloseHandle(file); CloseHandle(ev);
}

static void test_audioses(void)
{
    HMODULE m = LoadLibraryW(L"audioses.dll");
    CHECK(m != NULL, "audioses.dll loads");
    if (!m) return;
    WCHAR sys[MAX_PATH], path[MAX_PATH + 32];
    if (GetSystemDirectoryW(sys, MAX_PATH)) {
        swprintf(path, MAX_PATH + 32, L"%ls\\audioses.dll", sys);
        HMODULE m2 = LoadLibraryW(path);
        CHECK(m2 == m, "system32\\audioses.dll loads as same module (%p vs %p)", m2, m);
        if (m2) FreeLibrary(m2);
    }
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(m, "DllGetClassObject");
    HRESULT (WINAPI *cun)(void) = (void *)GetProcAddress(m, "DllCanUnloadNow");
    HRESULT (WINAPI *reg)(void) = (void *)GetProcAddress(m, "DllRegisterServer");
    HRESULT (WINAPI *unreg)(void) = (void *)GetProcAddress(m, "DllUnregisterServer");
    CHECK(gco && cun && reg && unreg, "audioses exports");
    if (cun) CHECK(cun() == S_FALSE, "audioses DllCanUnloadNow -> S_FALSE");
    if (reg) CHECK(reg() == S_OK, "audioses DllRegisterServer -> S_OK");
    if (unreg) CHECK(unreg() == S_OK, "audioses DllUnregisterServer -> S_OK");
    if (!gco) { FreeLibrary(m); return; }

    /* misuse / error paths */
    IClassFactory *cf = (void *)0x1;
    CHECK(gco(&CLSID_ShellLink_, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && !cf,
          "audioses unknown CLSID -> CLASS_E_CLASSNOTAVAILABLE");
    CHECK(gco(&IID_IAudioClient, &IID_IClassFactory, NULL) == E_POINTER, "audioses NULL out -> E_POINTER");
    cf = (void *)0x1;
    CHECK(gco(NULL, &IID_IClassFactory, (void **)&cf) == E_POINTER && !cf, "audioses NULL clsid -> E_POINTER");
    cf = (void *)0x1;
    CHECK(gco(&IID_IAudioClient, NULL, (void **)&cf) == E_POINTER && !cf, "audioses NULL iid -> E_POINTER");
    cf = (void *)0x1;
    CHECK(gco(&IID_IAudioClient, &IID_IAudioClient, (void **)&cf) == E_NOINTERFACE && !cf, "audioses bad iid -> E_NOINTERFACE");

    /* real WASAPI activation via audioses IMMDeviceActivator for IAudioClient and IAudioSessionManager */
    IMMDeviceEnumerator *en = NULL; IMMDevice *d = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en, "audioses enumerator");
    if (en) {
        CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK && d, "audioses default render endpoint");
        IMMDeviceEnumerator_Release(en);
    }
    const GUID *clsids[2] = { &IID_IAudioClient, &IID_IAudioSessionManager };
    for (int i = 0; i < 2; i++) {
        cf = NULL;
        HRESULT hr = gco(clsids[i], &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf, "audioses DllGetClassObject[%d] -> %08lx", i, hr);
        if (hr != S_OK || !cf) continue;
        IMMDeviceActivator *act = NULL;
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &IID_IMMDeviceActivator, (void **)&act) == CLASS_E_NOAGGREGATION && !act,
              "audioses factory rejects aggregation");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IAudioClient, (void **)&act) == E_NOINTERFACE && !act,
              "audioses factory bad interface -> E_NOINTERFACE");
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IMMDeviceActivator, (void **)&act);
        CHECK(hr == S_OK && act, "audioses factory creates IMMDeviceActivator -> %08lx", hr);
        if (hr == S_OK && act) {
            void *bad = (void *)1;
            CHECK(IMMDeviceActivator_Activate(act, clsids[i], NULL, NULL, &bad) == E_POINTER && !bad, "audioses activator NULL dev");
            CHECK(IMMDeviceActivator_Activate(act, clsids[i], d, NULL, NULL) == E_POINTER, "audioses activator NULL out");
            if (d) {
                if (i == 0) {
                    IAudioClient *ac = NULL;
                    CHECK(IMMDeviceActivator_Activate(act, &IID_IAudioClient, d, NULL, (void **)&ac) == S_OK && ac, "audioses activate IAudioClient");
                    if (ac) {
                        WAVEFORMATEX *mix = NULL;
                        CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "audioses IAudioClient::GetMixFormat");
                        CoTaskMemFree(mix);
                        IAudioClient_Release(ac);
                    }
                } else {
                    IAudioSessionManager *sm = NULL;
                    CHECK(IMMDeviceActivator_Activate(act, &IID_IAudioSessionManager, d, NULL, (void **)&sm) == S_OK && sm, "audioses activate IAudioSessionManager");
                    if (sm) IAudioSessionManager_Release(sm);
                }
            }
            IMMDeviceActivator_Release(act);
        }
        IClassFactory_Release(cf);
    }
    if (d) IMMDevice_Release(d);
    FreeLibrary(m);
}

/* Stack-allocated, non-refcounted IMMNotificationClient (Windows/MSDN: IMMDeviceEnumerator
 * never calls AddRef/Release on IMMNotificationClient and must finish any in-flight callbacks
 * before UnregisterEndpointNotificationCallback returns). */
typedef struct {
    IMMNotificationClient iface;
    LONG addrefs;
    LONG releases;
} StackNotifClient;

static HRESULT STDMETHODCALLTYPE snc_qi(IMMNotificationClient *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMMNotificationClient))) {
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE snc_addref(IMMNotificationClient *This)
{
    return (ULONG)InterlockedIncrement(&((StackNotifClient *)This)->addrefs);
}
static ULONG STDMETHODCALLTYPE snc_release(IMMNotificationClient *This)
{
    return (ULONG)InterlockedIncrement(&((StackNotifClient *)This)->releases);
}
static HRESULT STDMETHODCALLTYPE snc_state(IMMNotificationClient *This, LPCWSTR id, DWORD st) { (void)This; (void)id; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE snc_added(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE snc_removed(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE snc_default(IMMNotificationClient *This, EDataFlow f, ERole r, LPCWSTR id) { (void)This; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE snc_prop(IMMNotificationClient *This, LPCWSTR id, const PROPERTYKEY k) { (void)This; (void)id; (void)k; return S_OK; }
static IMMNotificationClientVtbl snc_vtbl = {
    snc_qi, snc_addref, snc_release, snc_state, snc_added, snc_removed, snc_default, snc_prop
};

static void test_notification_client(void)
{
    IMMDeviceEnumerator *en = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "notif: CoCreateInstance(MMDeviceEnumerator)");
    if (!en) return;

    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, NULL) == E_POINTER,
          "notif: Register(NULL) -> E_POINTER");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, NULL) == E_POINTER,
          "notif: Unregister(NULL) -> E_POINTER");

    StackNotifClient sc = { { &snc_vtbl }, 0, 0 };
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &sc.iface) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND),
          "notif: Unregister unknown -> E_NOTFOUND");
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &sc.iface) == S_OK,
          "notif: Register stack client");
    CHECK(sc.addrefs == 0 && sc.releases == 0,
          "notif: Register does not AddRef/Release (%ld/%ld)", sc.addrefs, sc.releases);
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &sc.iface) == S_OK,
          "notif: Unregister stack client");
    CHECK(sc.addrefs == 0 && sc.releases == 0,
          "notif: Unregister does not AddRef/Release (%ld/%ld)", sc.addrefs, sc.releases);
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &sc.iface) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND),
          "notif: second Unregister -> E_NOTFOUND");
    /* Immediately poison the stack object after Unregister returns (catches UAF if notify_main still uses it) */
    memset(&sc, 0xCC, sizeof sc);
    Sleep(20);

    /* NULL REFIID QueryInterface hardening on MMDeviceEnumerator / MMDevice / AudioClient */
    void *tmp = (void *)0x1;
    CHECK(IMMDeviceEnumerator_QueryInterface(en, NULL, &tmp) == E_POINTER && !tmp, "IMMDeviceEnumerator QI(NULL) -> E_POINTER");
    IMMDevice *d = NULL;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK && d) {
        tmp = (void *)0x1;
        CHECK(IMMDevice_QueryInterface(d, NULL, &tmp) == E_POINTER && !tmp, "IMMDevice QI(NULL) -> E_POINTER");
        IAudioClient *ac = NULL;
        if (IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac) {
            tmp = (void *)0x1;
            CHECK(IAudioClient_QueryInterface(ac, NULL, &tmp) == E_POINTER && !tmp, "IAudioClient QI(NULL) -> E_POINTER");
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(d);
    }
    IMMDeviceEnumerator_Release(en);
}

/* HKLM\...\MMDevices\Audio: Windows (and Wine's mmdevapi) keep every endpoint there, with DeviceState and Properties;
 * programs (anti-cheats' VM checks among them) read it directly (bug: the key did not exist). live: a real backend
 * answers (TITANIA_TEST_AUDIO_MOCK), else the null endpoint */
static void test_registry(int live)
{
    static const WCHAR base[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\";
    WCHAR path[512], buf[256];
    HKEY k = NULL;
    swprintf(path, 512, L"%lsCapture", base);   /* there without capture endpoints too (TITANIA_AUDIO=null) */
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS, "MMDevices\\Audio\\Capture missing");
    if (k) RegCloseKey(k);
    /* the same key in both registry views (Windows 10 2004+; Wine's propstore.c): a 32-bit program sees it too */
    k = NULL;
    swprintf(path, 512, L"%lsRender", base);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_SUCCESS, "Render key missing in the 32-bit view");
    if (k) RegCloseKey(k);
    WCHAR *id = default_endpoint_id(eRender);
    const WCHAR *guid = id ? wcsrchr(id, L'.') : NULL;   /* "{0.0.0.00000000}.{guid}" */
    CHECK(guid && guid[1] == L'{', "render endpoint id %ls", id ? id : L"(null)");
    if (!guid) { CoTaskMemFree(id); return; }
    guid++;
    swprintf(path, 512, L"%lsRender\\%ls", base, guid);
    DWORD state = 0, len = sizeof state, type = 0;
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"DeviceState", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, &type, &state, &len);
    CHECK(r == ERROR_SUCCESS && state == DEVICE_STATE_ACTIVE, "Render\\%ls DeviceState r=%ld state=%lu", guid, r, state);
    wcscat(path, L"\\Properties");
    len = sizeof buf;
    r = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},4", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, buf, &len);
    CHECK(r == ERROR_SUCCESS && !wcscmp(buf, guid), "PKEY_AudioEndpoint_GUID r=%ld %ls", r, r ? L"" : buf);
    /* the stored description is what the property store reports */
    IMMDeviceEnumerator *en; IMMDevice *d; IPropertyStore *ps; PROPVARIANT pv;
    len = sizeof buf;
    r = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"{a45c254e-df1c-4efd-8020-67d146a850e0},2", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, buf, &len);
    CHECK(r == ERROR_SUCCESS, "PKEY_Device_DeviceDesc r=%ld", r);
    if (r == ERROR_SUCCESS && CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK) {
        if (IMMDeviceEnumerator_GetDevice(en, id, &d) == S_OK) {
            if (IMMDevice_OpenPropertyStore(d, STGM_READ, &ps) == S_OK) {
                PropVariantInit(&pv);
                static const PROPERTYKEY desc_key = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 2 };
                CHECK(IPropertyStore_GetValue(ps, &desc_key, &pv) == S_OK && pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, buf),
                      "DeviceDesc registry '%ls' vs property store", buf);
                PropVariantClear(&pv);
                IPropertyStore_Release(ps);
            }
            IMMDevice_Release(d);
        }
        IMMDeviceEnumerator_Release(en);
    }
    /* misuse: an endpoint that does not exist has no key */
    swprintf(path, 512, L"%lsRender\\{00000000-0000-0000-0000-000000000000}", base);
    k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_FILE_NOT_FOUND, "null endpoint key exists");
    if (k) RegCloseKey(k);
    /* the next process's first enumerator, unelevated (Administrators deny-only: HKLM is read-only for it), still writes
     * the store as Windows' Audio Endpoint Builder service does (bug: the write was the program's and was refused): it
     * recreates this endpoint's key, and an endpoint of an earlier session that is gone becomes NOTPRESENT, but not from
     * the null endpoint, which knows no real ones (bug: a run without a sound server marked every endpoint NOTPRESENT) */
    static const WCHAR stale[] = L"{0BADC0DE-0000-4000-8000-000000000001}";
    WCHAR stale_path[512];
    DWORD active = DEVICE_STATE_ACTIVE;
    swprintf(stale_path, 512, L"%lsRender\\%ls", base, stale);
    CHECK(RegSetKeyValueW(HKEY_LOCAL_MACHINE, stale_path, L"DeviceState", REG_DWORD, &active, sizeof active) == ERROR_SUCCESS, "seed stale endpoint");
    swprintf(path, 512, L"%lsRender", base);
    k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS && RegDeleteTreeW(k, guid) == ERROR_SUCCESS,
          "delete Render\\%ls", guid);
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" enumerate", exe);
    HANDLE pt = NULL, rt = NULL;
    BYTE admins[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof admins, code = 99;
    SID_AND_ATTRIBUTES deny = { admins, 0 };
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &pt) && CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &sl) &&
        CreateRestrictedToken(pt, 0, 1, &deny, 0, NULL, 0, NULL, &rt) && CreateProcessAsUserW(rt, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 30000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else CHECK(0, "unelevated child %lu", GetLastError());
    CHECK(code == 0, "unelevated child exit %lu (1: HKLM writable, 2: no enumerator)", code);
    if (rt) CloseHandle(rt);
    if (pt) CloseHandle(pt);
    swprintf(path, 512, L"%lsRender\\%ls", base, guid);
    state = 0; len = sizeof state;
    r = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"DeviceState", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &state, &len);
    CHECK(r == ERROR_SUCCESS && state == DEVICE_STATE_ACTIVE, "unelevated: Render\\%ls r=%ld state=%lu", guid, r, state);
    state = 0; len = sizeof state;
    r = RegGetValueW(HKEY_LOCAL_MACHINE, stale_path, L"DeviceState", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &state, &len);
    DWORD want = live ? DEVICE_STATE_NOTPRESENT : DEVICE_STATE_ACTIVE;
    CHECK(r == ERROR_SUCCESS && state == want, "stale endpoint r=%ld state=%lu (want %lu)", r, state, want);
    if (k) { RegDeleteTreeW(k, stale); RegCloseKey(k); }
    CoTaskMemFree(id);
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
    if (argc > 1 && !strcmp(argv[1], "enumerate")) {   /* test_registry's unelevated child: the process's first enumerator */
        IMMDeviceEnumerator *en;
        HKEY k = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft", 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_ACCESS_DENIED) {
            if (k) RegCloseKey(k);
            return 1;
        }
        if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK) return 2;
        IMMDeviceEnumerator_Release(en);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "registry")) {   /* TITANIA_TEST_AUDIO_MOCK: the store with a live backend */
        test_registry(1);
        printf(ok ? "MMDEVAPI REGISTRY OK\n" : "MMDEVAPI REGISTRY FAILED\n");
        return !ok;
    }
    test_dll();
    test_audioses();
    test_notification_client();
    test_activate(st);
    test_registry(0);
    test_media_device(st);
    test_device_activator();
    test_driver();
    test_ksuser();
    st->lpVtbl->Release(st);
    printf(ok ? "MMDEVAPI OK\n" : "MMDEVAPI FAILED\n");
    return !ok;
}
