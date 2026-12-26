/* Hunt-16 P2A Gaming Audio regression test (test_h16c_aud_1440):
 *   H16C-1  (mmdevapi, xaudio2_fx, winmm_wave, dsound): < 4 KiB stack frames (small-stack guard page)
 *   H16C-3  (xaudio2_voice, dsound, audio): SelfPin across guest AppCalls (re-entrant Release UAF)
 *   H16C-5  (xaudio2_fx): X3DAudioCalculate curve TOCTOU on PointCount / pPoints
 *   H16C-6  (xaudio2_voice, mmdevapi, audio): tt_probe_com_slots (NX vtable rejection) + ConnectTo SEH leak
 *   H16C-7  (winmm_wave): wave_out worker ctrl_lock vs waveOutReset race (no late WOM_DONE)
 *   H16C-8  (audio): notify_main ExitThread/SEH recovery (nq.started cleared, notifications resume)
 *   H16C-9  (mmdevapi, audio, xaudio2_voice, dsound): post-AppCall tt_poke output writes + rollback
 *   H16C-10 (dsound): Device::run_app_fx fx_inflight SEH/ExitThread unwind + release_fx_slots SEH drain
 *   H16C-11 (winmm_wave): WOM_CLOSE / WIM_CLOSE SEH unwind handle leak
 *   H16C-12 (audio): AudioClient::SetClientProperties & AmbisonicsControl::SetData probes / TOCTOU
 *   H16C-14 (winmm_mci, winmm_midi): MCI_SOUND cmd_lock unlock & midiOutLongMsg post-CB raw write
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <ks.h>
#include <ksmedia.h>
#include <dsound.h>
#include <mediaobj.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <xaudio2.h>
#include <xapo.h>
#include <x3daudio.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

#define EXC_H16C_SEH 0xE016C001u

/* ---- Dual-arch real SEH unwind harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ---- Local COM GUIDs & minimal vtable definitions (mingw-version-independent) ---- */
DEFINE_GUID(SUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
DEFINE_GUID(IID_IMMDeviceActivator_, 0x3B0D0EA4, 0xD0A9, 0x4B0E, 0x93, 0x5B, 0x09, 0x51, 0x67, 0x46, 0xFA, 0xC0);
DEFINE_GUID(IID_IDeviceTopology_, 0x2A07407E, 0x6497, 0x4A18, 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F);
DEFINE_GUID(IID_IConnector_, 0x9C2C4058, 0x23F5, 0x41DE, 0x87, 0x7A, 0xDF, 0x3A, 0xF2, 0x36, 0xA0, 0x9E);
DEFINE_GUID(IID_IPart_, 0xAE2DE0E4, 0x5BCA, 0x4F2D, 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9);
DEFINE_GUID(IID_IAudioAmbisonicsControl_, 0x28724C91, 0xDF35, 0x4856, 0x9F, 0x76, 0xD6, 0xA2, 0x64, 0x13, 0xF3, 0xDF);
DEFINE_GUID(IID_ISpatialAudioClient_, 0xBBF8E066, 0xAAAA, 0x49BE, 0x9A, 0x4D, 0xFD, 0x2A, 0x85, 0x8E, 0xA2, 0x7F);
DEFINE_GUID(IID_ISpatialAudioObjectRenderStream_, 0xBAB5F473, 0xB423, 0x477B, 0x85, 0xF5, 0xB5, 0xA3, 0x32, 0xA0, 0x41, 0x53);
DEFINE_GUID(CLSID_DirectSoundBufferConfig_, 0xB2F586D4, 0x5558, 0x49D1, 0xA0, 0x7B, 0x32, 0x49, 0xDB, 0xBB, 0x95, 0xC2);
DEFINE_GUID(IID_IMediaObjectInPlace_, 0x651B9AD0, 0x0FC7, 0x4AA9, 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41);
DEFINE_GUID(CLSID_TestDmoH16C_1, 0xE116C001, 0x1440, 0x4A16, 0x90, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01);
DEFINE_GUID(CLSID_TestDmoH16C_2, 0xE116C002, 0x1440, 0x4A16, 0x90, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02);
DEFINE_GUID(CLSID_TestDmoH16C_3, 0xE116C003, 0x1440, 0x4A16, 0x90, 0x03, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03);
DEFINE_GUID(CLSID_TestDmoH16C_4, 0xE116C004, 0x1440, 0x4A16, 0x90, 0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x04);

typedef struct IMMDeviceActivator_ IMMDeviceActivator_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMMDeviceActivator_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMMDeviceActivator_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IMMDeviceActivator_ *);
    HRESULT (STDMETHODCALLTYPE *Activate)(IMMDeviceActivator_ *, REFIID, IMMDevice *, PROPVARIANT *, void **);
} IMMDeviceActivatorVtbl_;
struct IMMDeviceActivator_ { const IMMDeviceActivatorVtbl_ *lpVtbl; };

typedef struct IConnector_ IConnector_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IConnector_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IConnector_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IConnector_ *);
    HRESULT (STDMETHODCALLTYPE *GetType)(IConnector_ *, int *);
    HRESULT (STDMETHODCALLTYPE *GetDataFlow)(IConnector_ *, int *);
    HRESULT (STDMETHODCALLTYPE *ConnectTo)(IConnector_ *, IConnector_ *);
    HRESULT (STDMETHODCALLTYPE *Disconnect)(IConnector_ *);
    HRESULT (STDMETHODCALLTYPE *IsConnected)(IConnector_ *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetConnectedTo)(IConnector_ *, IConnector_ **);
    HRESULT (STDMETHODCALLTYPE *GetConnectorIdConnectedTo)(IConnector_ *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetDeviceIdConnectedTo)(IConnector_ *, LPWSTR *);
} IConnectorVtbl_;
struct IConnector_ { const IConnectorVtbl_ *lpVtbl; };

typedef struct IDeviceTopology_ IDeviceTopology_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDeviceTopology_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IDeviceTopology_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IDeviceTopology_ *);
    HRESULT (STDMETHODCALLTYPE *GetConnectorCount)(IDeviceTopology_ *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetConnector)(IDeviceTopology_ *, UINT, IConnector_ **);
    HRESULT (STDMETHODCALLTYPE *GetSubunitCount)(IDeviceTopology_ *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetSubunit)(IDeviceTopology_ *, UINT, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetPartById)(IDeviceTopology_ *, UINT, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetDeviceId)(IDeviceTopology_ *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetSignalPath)(IDeviceTopology_ *, IUnknown *, IUnknown *, BOOL, IUnknown **);
} IDeviceTopologyVtbl_;
struct IDeviceTopology_ { const IDeviceTopologyVtbl_ *lpVtbl; };

typedef struct IAudioAmbisonicsControl_ IAudioAmbisonicsControl_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAudioAmbisonicsControl_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAudioAmbisonicsControl_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IAudioAmbisonicsControl_ *);
    HRESULT (STDMETHODCALLTYPE *SetData)(IAudioAmbisonicsControl_ *, const void *, UINT32);
    HRESULT (STDMETHODCALLTYPE *SetHeadTracking)(IAudioAmbisonicsControl_ *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetHeadTracking)(IAudioAmbisonicsControl_ *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *SetRotation)(IAudioAmbisonicsControl_ *, float, float, float, float);
} IAudioAmbisonicsControlVtbl_;
struct IAudioAmbisonicsControl_ { const IAudioAmbisonicsControlVtbl_ *lpVtbl; };

typedef struct ISpatialAudioClient_ ISpatialAudioClient_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ISpatialAudioClient_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ISpatialAudioClient_ *);
    ULONG (STDMETHODCALLTYPE *Release)(ISpatialAudioClient_ *);
    HRESULT (STDMETHODCALLTYPE *GetStaticObjectPosition)(ISpatialAudioClient_ *, UINT32, float *, float *, float *);
    HRESULT (STDMETHODCALLTYPE *GetNativeStaticObjectTypeMask)(ISpatialAudioClient_ *, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *GetMaxDynamicObjectCount)(ISpatialAudioClient_ *, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *GetSupportedAudioObjectFormatEnumerator)(ISpatialAudioClient_ *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetMaxFrameCount)(ISpatialAudioClient_ *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *IsAudioObjectFormatSupported)(ISpatialAudioClient_ *, const WAVEFORMATEX *);
    HRESULT (STDMETHODCALLTYPE *IsSpatialAudioStreamAvailable)(ISpatialAudioClient_ *, REFIID, const PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *ActivateSpatialAudioStream)(ISpatialAudioClient_ *, const PROPVARIANT *, REFIID, void **);
} ISpatialAudioClientVtbl_;
struct ISpatialAudioClient_ { const ISpatialAudioClientVtbl_ *lpVtbl; };

typedef struct {
    const WAVEFORMATEX *ObjectFormat;
    UINT32 StaticObjectTypeMask;
    UINT32 MinDynamicObjectCount;
    UINT32 MaxDynamicObjectCount;
    int Category;
    HANDLE EventHandle;
    IUnknown *NotifyObject;
} SPATIAL_ACTIVATION_PARAMS_;

typedef struct IMediaObjectInPlace_ IMediaObjectInPlace_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMediaObjectInPlace_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMediaObjectInPlace_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IMediaObjectInPlace_ *);
    HRESULT (STDMETHODCALLTYPE *Process)(IMediaObjectInPlace_ *, ULONG, BYTE *, int64_t, DWORD);
    HRESULT (STDMETHODCALLTYPE *Clone)(IMediaObjectInPlace_ *, IMediaObjectInPlace_ **);
    HRESULT (STDMETHODCALLTYPE *GetLatency)(IMediaObjectInPlace_ *, int64_t *);
} IMediaObjectInPlaceVtbl_;
struct IMediaObjectInPlace_ { const IMediaObjectInPlaceVtbl_ *lpVtbl; };

/* ==================================================================
 * H16C-12: AudioClient::SetClientProperties & AmbisonicsControl::SetData
 * ================================================================== */
static void test_h16c12_audio_probes(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient2 *ac2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    hr = IMMDevice_Activate(dev, &IID_IAudioClient2, CLSCTX_ALL, NULL, (void **)&ac2);
    NEED(hr == S_OK && ac2, "Activate IAudioClient2 hr=0x%lx", (unsigned long)hr);

    /* Unreadable props pointer -> E_POINTER (no SIGSEGV) */
    hr = IAudioClient2_SetClientProperties(ac2, (const AudioClientProperties *)(uintptr_t)0x1000);
    CHECK(hr == E_POINTER, "SetClientProperties bad ptr hr=0x%lx", (unsigned long)hr);

    /* 12-byte Win8 struct right before a PAGE_NOACCESS page: must not over-read bytes 12..15 */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(pages != NULL, "VirtualAlloc");
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    struct { UINT32 cbSize; BOOL bIsOffload; int eCategory; } *win8 = (void *)(pages + 4096 - 12);
    win8->cbSize = 12;
    win8->bIsOffload = FALSE;
    win8->eCategory = 0;
    hr = IAudioClient2_SetClientProperties(ac2, (const AudioClientProperties *)win8);
    CHECK(hr == S_OK, "SetClientProperties 12-byte at page end hr=0x%lx", (unsigned long)hr);

    /* AmbisonicsControl::SetData probes */
    struct { UINT32 cbSize; BOOL bIsOffload; int eCategory; int Options; } acp_amb = { 16, FALSE, 0, 4 /* AUDCLNT_STREAMOPTIONS_AMBISONICS */ };
    hr = IAudioClient2_SetClientProperties(ac2, (const AudioClientProperties *)&acp_amb);
    CHECK(hr == S_OK, "SetClientProperties ambisonics hr=0x%lx", (unsigned long)hr);
    WAVEFORMATEXTENSIBLE wf;
    memset(&wf, 0, sizeof(wf));
    wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    wf.Format.nChannels = 4;
    wf.Format.nSamplesPerSec = 48000;
    wf.Format.wBitsPerSample = 32;
    wf.Format.nBlockAlign = 16;
    wf.Format.nAvgBytesPerSec = 48000 * 16;
    wf.Format.cbSize = 22;
    wf.Samples.wValidBitsPerSample = 32;
    wf.dwChannelMask = 0;
    wf.SubFormat = SUBTYPE_IEEE_FLOAT_;
    hr = IAudioClient2_Initialize(ac2, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, &wf.Format, NULL);
    if (hr == S_OK) {
        IAudioAmbisonicsControl_ *amb = NULL;
        hr = IAudioClient2_GetService(ac2, &IID_IAudioAmbisonicsControl_, (void **)&amb);
        CHECK(hr == S_OK && amb, "GetService IAudioAmbisonicsControl hr=0x%lx", (unsigned long)hr);
        if (amb) {
            struct { UINT32 size, version, type, ordering, norm, order, ch; UINT32 *map; } ap = { 0 };
            ap.size = sizeof(ap);
            ap.version = 1;
            ap.order = 1;
            ap.ch = 4;
            ap.map = (UINT32 *)(uintptr_t)0x1000;
            hr = amb->lpVtbl->SetData(amb, (const void *)(uintptr_t)0x1000, sizeof(ap));
            CHECK(hr == E_POINTER, "Ambisonics SetData bad params hr=0x%lx", (unsigned long)hr);
            hr = amb->lpVtbl->SetData(amb, &ap, sizeof(ap));
            CHECK(hr == E_POINTER, "Ambisonics SetData bad map hr=0x%lx", (unsigned long)hr);
            UINT32 good_map[4] = { 0, 1, 2, 3 };
            ap.map = good_map;
            hr = amb->lpVtbl->SetData(amb, &ap, sizeof(ap));
            CHECK(hr == S_OK, "Ambisonics SetData valid map hr=0x%lx", (unsigned long)hr);
            amb->lpVtbl->Release(amb);
        }
    }
    VirtualFree(pages, 0, MEM_RELEASE);
    IAudioClient2_Release(ac2);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ==================================================================
 * H16C-6: NX COM vtable rejection + ConnectTo SEH unwind leak
 * ================================================================== */
typedef struct {
    IConnector_ iface;
    LONG refs;
    int throw_in_getflow;
    IConnector_ *drop_target;
} MockConn;

static HRESULT STDMETHODCALLTYPE mconn_qi(IConnector_ *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IConnector_)) {
        *out = This;
        InterlockedIncrement(&((MockConn *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mconn_addref(IConnector_ *This) { return InterlockedIncrement(&((MockConn *)This)->refs); }
static ULONG STDMETHODCALLTYPE mconn_release(IConnector_ *This) { return InterlockedDecrement(&((MockConn *)This)->refs); }
static HRESULT STDMETHODCALLTYPE mconn_type(IConnector_ *This, int *t) { (void)This; *t = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mconn_flow(IConnector_ *This, int *f)
{
    MockConn *m = (MockConn *)This;
    if (m->drop_target) {
        IConnector_ *t = m->drop_target;
        m->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->throw_in_getflow) RaiseException(EXC_H16C_SEH, 0, 0, NULL);
    *f = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mconn_stub(IConnector_ *This, ...) { (void)This; return E_NOTIMPL; }
static const IConnectorVtbl_ mconn_vtbl = {
    mconn_qi, mconn_addref, mconn_release, mconn_type, mconn_flow,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *, IConnector_ *))mconn_stub,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *))mconn_stub,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *, BOOL *))mconn_stub,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *, IConnector_ **))mconn_stub,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *, LPWSTR *))mconn_stub,
    (HRESULT (STDMETHODCALLTYPE *)(IConnector_ *, LPWSTR *))mconn_stub,
};

struct conn_seh_arg { IConnector_ *target; MockConn *mock; };
static void run_connect_seh(void *p)
{
    struct conn_seh_arg *a = (struct conn_seh_arg *)p;
    a->target->lpVtbl->ConnectTo(a->target, &a->mock->iface);
}

typedef struct { IUnknown iface; void *nx_xapo; } BadXapoFactory;
static HRESULT STDMETHODCALLTYPE bxf_qi(IUnknown *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IXAPO)) { *out = ((BadXapoFactory *)This)->nx_xapo; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bxf_addref(IUnknown *This) { (void)This; return 2; }
static ULONG STDMETHODCALLTYPE bxf_release(IUnknown *This) { (void)This; return 1; }
static IUnknownVtbl bxf_vtbl = { bxf_qi, bxf_addref, bxf_release };

static void test_h16c6_com_nx_and_connect_seh(void)
{
    /* Non-executable RW page simulating malicious/corrupted COM vtable */
    BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(nx_page != NULL, "VirtualAlloc NX page");
    memset(nx_page, 0xC3, 64);
    void **nx_vtbl = (void **)(nx_page + 128);
    for (int i = 0; i < 16; i++) nx_vtbl[i] = nx_page;
    struct { void **vtbl; } nx_obj = { nx_vtbl };

    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en, "MMDeviceEnumerator");
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev, "GetDefaultAudioEndpoint");

    /* RegisterEndpointNotificationCallback with NX vtable -> E_POINTER */
    hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, (IMMNotificationClient *)&nx_obj);
    CHECK(hr == E_POINTER, "RegisterEndpointNotificationCallback NX hr=0x%lx", (unsigned long)hr);

    /* MMDevice::Activator::Activate with NX IMMDevice* & unreadable REFIID -> E_POINTER */
    IMMDeviceActivator_ *act = NULL;
    hr = IMMDevice_QueryInterface(dev, &IID_IMMDeviceActivator_, (void **)&act);
    if (hr == S_OK && act) {
        void *out = (void *)(uintptr_t)0xdead;
        hr = act->lpVtbl->Activate(act, &IID_IAudioClient, (IMMDevice *)&nx_obj, NULL, &out);
        CHECK(hr == E_POINTER && out == NULL, "MMDevice::Activator NX hr=0x%lx", (unsigned long)hr);
        out = (void *)(uintptr_t)0xdead;
        hr = act->lpVtbl->Activate(act, (REFIID)(uintptr_t)0x1000, dev, NULL, &out);
        CHECK(hr == E_POINTER && out == NULL, "MMDevice::Activator bad REFIID hr=0x%lx", (unsigned long)hr);
        act->lpVtbl->Release(act);
    }
    /* audioses.dll AudioSesActivator::Activate with NX IMMDevice* & unreadable REFIID -> E_POINTER */
    HMODULE has = LoadLibraryA("audioses.dll");
    if (has) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t dgco = (dgco_t)GetProcAddress(has, "DllGetClassObject");
        IClassFactory *cf = NULL;
        if (dgco && dgco(&IID_IAudioClient, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
            IMMDeviceActivator_ *a2 = NULL;
            if (IClassFactory_CreateInstance(cf, NULL, &IID_IMMDeviceActivator_, (void **)&a2) == S_OK && a2) {
                void *out = (void *)(uintptr_t)0xdead;
                hr = a2->lpVtbl->Activate(a2, &IID_IAudioClient, (IMMDevice *)&nx_obj, NULL, &out);
                CHECK(hr == E_POINTER && out == NULL, "AudioSesActivator NX hr=0x%lx", (unsigned long)hr);
                out = (void *)(uintptr_t)0xdead;
                hr = a2->lpVtbl->Activate(a2, (REFIID)(uintptr_t)0x1000, dev, NULL, &out);
                CHECK(hr == E_POINTER && out == NULL, "AudioSesActivator bad REFIID hr=0x%lx", (unsigned long)hr);
                a2->lpVtbl->Release(a2);
            }
            IClassFactory_Release(cf);
        }
    }

    /* EndpointVolume, SessionManager2, SessionControl NX vtable rejection */
    IAudioEndpointVolume *ev = NULL;
    if (IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev) == S_OK && ev) {
        hr = IAudioEndpointVolume_RegisterControlChangeNotify(ev, (IAudioEndpointVolumeCallback *)&nx_obj);
        CHECK(hr == E_POINTER, "EndpointVolume NX hr=0x%lx", (unsigned long)hr);
        IAudioEndpointVolume_Release(ev);
    }
    IAudioSessionManager2 *sm = NULL;
    if (IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm) {
        hr = IAudioSessionManager2_RegisterSessionNotification(sm, (IAudioSessionNotification *)&nx_obj);
        CHECK(hr == E_POINTER, "SessionManager NX hr=0x%lx", (unsigned long)hr);
        IAudioSessionControl *sc = NULL;
        if (IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc) {
            hr = IAudioSessionControl_RegisterAudioSessionNotification(sc, (IAudioSessionEvents *)&nx_obj);
            CHECK(hr == E_POINTER, "SessionControl NX hr=0x%lx", (unsigned long)hr);
            IAudioSessionControl_Release(sc);
        }
        IAudioSessionManager2_Release(sm);
    }

    /* EndpointTopology::Connector::ConnectTo NX + SEH unwind leak + GetSignalPath NX */
    IDeviceTopology_ *topo = NULL;
    if (IMMDevice_Activate(dev, &IID_IDeviceTopology_, CLSCTX_ALL, NULL, (void **)&topo) == S_OK && topo) {
        IUnknown *path = (IUnknown *)(uintptr_t)0xdead;
        hr = topo->lpVtbl->GetSignalPath(topo, (IUnknown *)&nx_obj, (IUnknown *)&nx_obj, FALSE, &path);
        CHECK(hr == E_POINTER && path == NULL, "GetSignalPath NX hr=0x%lx", (unsigned long)hr);
        IConnector_ *con = NULL;
        if (topo->lpVtbl->GetConnector(topo, 0, &con) == S_OK && con) {
            hr = con->lpVtbl->ConnectTo(con, (IConnector_ *)&nx_obj);
            CHECK(hr == E_POINTER, "ConnectTo NX hr=0x%lx", (unsigned long)hr);

            MockConn mc = { { &mconn_vtbl }, 1, 1, NULL };
            struct conn_seh_arg arg = { con, &mc };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(run_connect_seh, &arg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H16C_SEH, "ConnectTo SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(mc.refs == 1, "ConnectTo SEH unwind leaked c: refs=%ld", (long)mc.refs);
            con->lpVtbl->Release(con);
        }
        topo->lpVtbl->Release(topo);
    }

    /* XAudio2 RegisterForCallbacks + CreateSourceVoice NX XAPO */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (WINAPI *xa2c_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
        xa2c_t xa2c = (xa2c_t)GetProcAddress(hxa, "XAudio2Create");
        IXAudio2 *xa = NULL;
        if (xa2c && xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa) {
            hr = IXAudio2_RegisterForCallbacks(xa, (IXAudio2EngineCallback *)&nx_obj);
            CHECK(hr == XAUDIO2_E_INVALID_CALL, "XAudio2 RegisterForCallbacks NX hr=0x%lx", (unsigned long)hr);
            IXAudio2MasteringVoice *mv = NULL;
            if (IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv) {
                WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
                XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&nx_obj, TRUE, 2 };
                XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
                IXAudio2SourceVoice *sv = NULL;
                hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain);
                CHECK(hr == XAUDIO2_E_INVALID_CALL && sv == NULL, "CreateSourceVoice NX d.pEffect hr=0x%lx", (unsigned long)hr);

                BadXapoFactory bxf = { { &bxf_vtbl }, &nx_obj };
                desc.pEffect = &bxf.iface;
                hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain);
                CHECK(hr == XAUDIO2_E_INVALID_CALL && sv == NULL, "CreateSourceVoice NX IXAPO hr=0x%lx", (unsigned long)hr);

                IXAudio2Voice_DestroyVoice((IXAudio2Voice *)mv);
            }
            IXAudio2_Release(xa);
        }
    }

    VirtualFree(nx_page, 0, MEM_RELEASE);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ==================================================================
 * H16C-3: SelfPin across guest AppCalls (re-entrant Release UAF)
 * ================================================================== */
typedef struct {
    IStream iface;
    LONG refs;
    IUnknown *drop_target;
} DropStream;
static HRESULT STDMETHODCALLTYPE dstm_qi(IStream *This, REFIID iid, void **out) { (void)This; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE dstm_addref(IStream *This) { return InterlockedIncrement(&((DropStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE dstm_release(IStream *This) { return InterlockedDecrement(&((DropStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE dstm_read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    DropStream *s = (DropStream *)This;
    (void)pv; (void)cb;
    if (s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE dstm_write(IStream *This, const void *pv, ULONG cb, ULONG *pcbW) { (void)This; (void)pv; (void)cb; if (pcbW) *pcbW = 0; return S_OK; }
static IStreamVtbl dstm_vtbl = { dstm_qi, dstm_addref, dstm_release, dstm_read, dstm_write, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

typedef struct {
    IXAPO iface;
    IXAPOParameters params;
    LONG refs;
    IXAudio2 *drop_xa;
    void *protect_page;
} MockXapo;

static HRESULT STDMETHODCALLTYPE mxp_qi(IXAPO *This, REFIID iid, void **out);
static ULONG STDMETHODCALLTYPE mxp_addref(IXAPO *This) { return InterlockedIncrement(&((MockXapo *)This)->refs); }
static ULONG STDMETHODCALLTYPE mxp_release(IXAPO *This) { return InterlockedDecrement(&((MockXapo *)This)->refs); }
static HRESULT STDMETHODCALLTYPE mxp_getprops(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **pp)
{
    MockXapo *m = (MockXapo *)This;
    if (m->drop_xa) {
        IXAudio2 *x = m->drop_xa;
        m->drop_xa = NULL;
        IXAudio2_Release(x);
    }
    if (m->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &oldp);
        m->protect_page = NULL;
    }
    *pp = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE mxp_supp(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mxp_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void STDMETHODCALLTYPE mxp_reset(IXAPO *This) { (void)This; }
static HRESULT STDMETHODCALLTYPE mxp_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *i, UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *o) { (void)This; (void)ni; (void)i; (void)no; (void)o; return S_OK; }
static void STDMETHODCALLTYPE mxp_unlock(IXAPO *This) { (void)This; }
static void STDMETHODCALLTYPE mxp_proc(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *i, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *o, BOOL en) { (void)This; (void)ni; (void)i; (void)no; (void)o; (void)en; }
static UINT32 STDMETHODCALLTYPE mxp_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static MockXapo *mxp_from_params(IXAPOParameters *p) { return (MockXapo *)((char *)p - offsetof(MockXapo, params)); }
static HRESULT STDMETHODCALLTYPE mxpp_qi(IXAPOParameters *This, REFIID iid, void **out) { return mxp_qi(&mxp_from_params(This)->iface, iid, out); }
static ULONG STDMETHODCALLTYPE mxpp_addref(IXAPOParameters *This) { return mxp_addref(&mxp_from_params(This)->iface); }
static ULONG STDMETHODCALLTYPE mxpp_release(IXAPOParameters *This) { return mxp_release(&mxp_from_params(This)->iface); }
static void STDMETHODCALLTYPE mxpp_set(IXAPOParameters *This, const void *p, UINT32 n)
{
    MockXapo *m = mxp_from_params(This);
    (void)p; (void)n;
    if (m->drop_xa) {
        IXAudio2 *x = m->drop_xa;
        m->drop_xa = NULL;
        IXAudio2_Release(x);
    }
}
static void STDMETHODCALLTYPE mxpp_get(IXAPOParameters *This, void *p, UINT32 n) { (void)This; if (p && n) memset(p, 0, n); }

static IXAPOVtbl mxp_vtbl = { mxp_qi, mxp_addref, mxp_release, mxp_getprops, mxp_supp, mxp_supp, mxp_init, mxp_reset, mxp_lock, mxp_unlock, mxp_proc, mxp_calc, mxp_calc };
static IXAPOParametersVtbl mxpp_vtbl = { mxpp_qi, mxpp_addref, mxpp_release, mxpp_set, mxpp_get };
static HRESULT STDMETHODCALLTYPE mxp_qi(IXAPO *This, REFIID iid, void **out)
{
    MockXapo *m = (MockXapo *)This;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = &m->iface; InterlockedIncrement(&m->refs); return S_OK; }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) { *out = &m->params; InterlockedIncrement(&m->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}

static void test_h16c3_selfpin_reentrant_release(void)
{
    /* 1. EndpointTopology::Connector::ConnectTo drops last ref on Connector/Topology inside GetDataFlow */
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en) {
        if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev) {
            IDeviceTopology_ *topo = NULL;
            if (IMMDevice_Activate(dev, &IID_IDeviceTopology_, CLSCTX_ALL, NULL, (void **)&topo) == S_OK && topo) {
                IConnector_ *con = NULL;
                if (topo->lpVtbl->GetConnector(topo, 0, &con) == S_OK && con) {
                    topo->lpVtbl->Release(topo); /* con holds the only remaining ref to EndpointTopology */
                    topo = NULL;
                    MockConn mc = { { &mconn_vtbl }, 1, 0, con };
                    HRESULT hr = con->lpVtbl->ConnectTo(con, &mc.iface);
                    CHECK(hr == E_INVALIDARG || hr == (HRESULT)0x80070224, "ConnectTo SelfPin hr=0x%lx", (unsigned long)hr);
                    CHECK(mc.drop_target == NULL && mc.refs == 1, "ConnectTo SelfPin dropped=%p refs=%ld", (void *)mc.drop_target, (long)mc.refs);
                }
                if (topo) topo->lpVtbl->Release(topo);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    /* 2. BufferConfig::Load drops last ref on IPersistStream inside IStream::Read */
    IPersistStream *ps = NULL;
    if (CoCreateInstance(&CLSID_DirectSoundBufferConfig_, NULL, CLSCTX_ALL, &IID_IPersistStream, (void **)&ps) == S_OK && ps) {
        DropStream ds = { { &dstm_vtbl }, 1, (IUnknown *)ps };
        HRESULT hr = IPersistStream_Load(ps, &ds.iface);
        CHECK(hr == S_OK && ds.drop_target == NULL, "BufferConfig::Load SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* 3. XAudio2::CreateSourceVoice + CommitChanges drop last ref on IXAudio2 inside XAPO callback */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (WINAPI *xa2c_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
        xa2c_t xa2c = (xa2c_t)GetProcAddress(hxa, "XAudio2Create");
        IXAudio2 *xa = NULL;
        if (xa2c && xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa) {
            IXAudio2MasteringVoice *mv = NULL;
            if (IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv) {
                MockXapo mx = { { &mxp_vtbl }, { &mxpp_vtbl }, 1, xa, NULL };
                WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
                XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&mx.iface, TRUE, 2 };
                XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
                IXAudio2SourceVoice *sv = NULL;
                /* CreateSourceVoice drops last ref on xa inside GetRegistrationProperties, then commits sv */
                HRESULT hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain);
                CHECK(hr == S_OK && sv != NULL && mx.drop_xa == NULL, "CreateSourceVoice SelfPin hr=0x%lx", (unsigned long)hr);
                /* xa was already released inside CreateSourceVoice; SelfPin released it on return -> destroyed mv+sv */
                CHECK(mx.refs == 1, "CreateSourceVoice SelfPin mx.refs=%ld", (long)mx.refs);
            } else {
                IXAudio2_Release(xa);
            }
        }
        /* CommitChanges SelfPin */
        xa = NULL;
        if (xa2c && xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa) {
            IXAudio2MasteringVoice *mv = NULL;
            if (IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv) {
                MockXapo mx = { { &mxp_vtbl }, { &mxpp_vtbl }, 1, NULL, NULL };
                WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
                XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&mx.iface, TRUE, 2 };
                XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
                IXAudio2SourceVoice *sv = NULL;
                if (IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain) == S_OK && sv) {
                    DWORD param = 123;
                    IXAudio2Voice_SetEffectParameters((IXAudio2Voice *)sv, 0, &param, sizeof(param), 42);
                    mx.drop_xa = xa;
                    HRESULT hr = IXAudio2_CommitChanges(xa, 42);
                    CHECK(hr == S_OK && mx.drop_xa == NULL, "CommitChanges SelfPin hr=0x%lx", (unsigned long)hr);
                    CHECK(mx.refs == 1, "CommitChanges SelfPin mx.refs=%ld", (long)mx.refs);
                } else {
                    IXAudio2Voice_DestroyVoice((IXAudio2Voice *)mv);
                    IXAudio2_Release(xa);
                }
            } else {
                IXAudio2_Release(xa);
            }
        }
    }
}

/* ==================================================================
 * H16C-8: audio.cpp notify_main ExitThread recovery
 * ================================================================== */
typedef struct {
    IAudioEndpointVolumeCallback iface;
    LONG refs;
    volatile LONG calls;
    volatile LONG exit_once;
    HANDLE ev;
} VolNotifyCb;
static HRESULT STDMETHODCALLTYPE vnc_qi(IAudioEndpointVolumeCallback *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioEndpointVolumeCallback)) {
        *out = This; InterlockedIncrement(&((VolNotifyCb *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE vnc_addref(IAudioEndpointVolumeCallback *This) { return InterlockedIncrement(&((VolNotifyCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE vnc_release(IAudioEndpointVolumeCallback *This) { return InterlockedDecrement(&((VolNotifyCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE vnc_notify(IAudioEndpointVolumeCallback *This, PAUDIO_VOLUME_NOTIFICATION_DATA d)
{
    VolNotifyCb *c = (VolNotifyCb *)This;
    (void)d;
    InterlockedIncrement(&c->calls);
    if (c->ev) SetEvent(c->ev);
    if (c->exit_once && InterlockedExchange(&c->exit_once, 0))
        ExitThread(0);
    return S_OK;
}
static IAudioEndpointVolumeCallbackVtbl vnc_vtbl = { vnc_qi, vnc_addref, vnc_release, vnc_notify };

static void test_h16c8_notify_main_recovery(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioEndpointVolume *ev = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en, "MMDeviceEnumerator");
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev, "GetDefaultAudioEndpoint");
    hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
    NEED(hr == S_OK && ev, "Activate IAudioEndpointVolume");

    VolNotifyCb cb_boom = { { &vnc_vtbl }, 1, 0, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
    VolNotifyCb cb_ok = { { &vnc_vtbl }, 1, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    hr = IAudioEndpointVolume_RegisterControlChangeNotify(ev, &cb_boom.iface);
    CHECK(hr == S_OK, "Register cb_boom hr=0x%lx", (unsigned long)hr);

    /* Trigger volume change so notify_main runs cb_boom and calls ExitThread(0) */
    IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.33f, NULL);
    DWORD w = WaitForSingleObject(cb_boom.ev, 1500);
    CHECK(w == WAIT_OBJECT_0, "cb_boom ran w=%lu", (unsigned long)w);
    Sleep(30); /* let ExitThread finish unwind */
    IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &cb_boom.iface);

    /* Register cb_ok and trigger another volume change: notify_main MUST restart and deliver! */
    hr = IAudioEndpointVolume_RegisterControlChangeNotify(ev, &cb_ok.iface);
    CHECK(hr == S_OK, "Register cb_ok hr=0x%lx", (unsigned long)hr);
    IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.67f, NULL);
    w = WaitForSingleObject(cb_ok.ev, 1500);
    CHECK(w == WAIT_OBJECT_0 && cb_ok.calls >= 1, "notify_main recovered after ExitThread: w=%lu calls=%ld", (unsigned long)w, (long)cb_ok.calls);

    IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &cb_ok.iface);
    CloseHandle(cb_boom.ev);
    CloseHandle(cb_ok.ev);
    IAudioEndpointVolume_Release(ev);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ==================================================================
 * H16C-9: Post-AppCall unprobed raw guest output writes
 * ================================================================== */
typedef struct {
    IUnknown iface;
    LONG refs;
    void *protect_ro_page;
    void *protect_na_page;
} ProtectHandler;
static HRESULT STDMETHODCALLTYPE ph_qi(IUnknown *This, REFIID iid, void **out) { (void)This; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ph_addref(IUnknown *This)
{
    ProtectHandler *h = (ProtectHandler *)This;
    DWORD oldp = 0;
    if (h->protect_ro_page) { VirtualProtect(h->protect_ro_page, 4096, PAGE_READONLY, &oldp); h->protect_ro_page = NULL; }
    if (h->protect_na_page) { VirtualProtect(h->protect_na_page, 4096, PAGE_NOACCESS, &oldp); h->protect_na_page = NULL; }
    return InterlockedIncrement(&h->refs);
}
static ULONG STDMETHODCALLTYPE ph_release(IUnknown *This) { return InterlockedDecrement(&((ProtectHandler *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ph_slot3(IUnknown *This, void *a) { (void)This; (void)a; return S_OK; }
static struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IUnknown *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IUnknown *);
    ULONG (STDMETHODCALLTYPE *Release)(IUnknown *);
    HRESULT (STDMETHODCALLTYPE *Slot3)(IUnknown *, void *);
} ph_vtbl = { ph_qi, ph_addref, ph_release, ph_slot3 };

static void test_h16c9_post_appcall_writes(void)
{
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(ro_page && na_page, "VirtualAlloc pages");
    DWORD oldp = 0;

    /* 1. ActivateAudioInterfaceAsync: handler->AddRef protects op_out RO and iid NA */
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    if (hmm) {
        typedef HRESULT (WINAPI *aaia_t)(LPCWSTR, REFIID, PROPVARIANT *, IUnknown *, IUnknown **);
        aaia_t aaia = (aaia_t)GetProcAddress(hmm, "ActivateAudioInterfaceAsync");
        if (aaia) {
            GUID *iid_p = (GUID *)na_page;
            *iid_p = IID_IAudioClient;
            IUnknown **op_out = (IUnknown **)ro_page;
            *op_out = NULL;
            ProtectHandler ph = { { (IUnknownVtbl *)&ph_vtbl }, 1, ro_page, na_page };
            HRESULT hr = aaia(L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", iid_p, NULL, &ph.iface, op_out);
            CHECK(hr == E_POINTER, "ActivateAudioInterfaceAsync post-CB RO op_out hr=0x%lx", (unsigned long)hr);
            CHECK(ph.refs == 1, "ActivateAudioInterfaceAsync rollback handler refs=%ld", (long)ph.refs);
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            VirtualProtect(na_page, 4096, PAGE_READWRITE, &oldp);
        }
    }

    /* 2. XAudio2::CreateSourceVoice: XAPO protects out page RO during build_and_lock_fx */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (WINAPI *xa2c_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
        xa2c_t xa2c = (xa2c_t)GetProcAddress(hxa, "XAudio2Create");
        IXAudio2 *xa = NULL;
        if (xa2c && xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa) {
            IXAudio2MasteringVoice *mv = NULL;
            if (IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv) {
                MockXapo mx = { { &mxp_vtbl }, { &mxpp_vtbl }, 1, NULL, ro_page };
                WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
                XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&mx.iface, TRUE, 2 };
                XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
                IXAudio2SourceVoice **sv_out = (IXAudio2SourceVoice **)ro_page;
                *sv_out = NULL;
                HRESULT hr = IXAudio2_CreateSourceVoice(xa, sv_out, &wf, 0, 2.0f, NULL, NULL, &chain);
                CHECK(hr == XAUDIO2_E_INVALID_CALL, "CreateSourceVoice post-CB RO out hr=0x%lx", (unsigned long)hr);
                CHECK(mx.refs == 1, "CreateSourceVoice post-CB rollback mx.refs=%ld", (long)mx.refs);
                VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
                IXAudio2Voice_DestroyVoice((IXAudio2Voice *)mv);
            }
            IXAudio2_Release(xa);
        }
    }

    /* 3. ISpatialAudioClient::ActivateSpatialAudioStream: NotifyObject->AddRef protects out RO */
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en) {
        if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev) {
            ISpatialAudioClient_ *sac = NULL;
            if (IMMDevice_Activate(dev, &IID_ISpatialAudioClient_, CLSCTX_ALL, NULL, (void **)&sac) == S_OK && sac) {
                WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
                HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
                ProtectHandler ph = { { (IUnknownVtbl *)&ph_vtbl }, 1, ro_page, NULL };
                SPATIAL_ACTIVATION_PARAMS_ sap = { &wf, 0, 0, 1, 0, ev, &ph.iface };
                PROPVARIANT pv;
                memset(&pv, 0, sizeof(pv));
                pv.vt = VT_BLOB;
                pv.blob.cbSize = sizeof(sap);
                pv.blob.pBlobData = (BYTE *)&sap;
                void **out = (void **)ro_page;
                *out = NULL;
                HRESULT hr = sac->lpVtbl->ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream_, out);
                CHECK(hr == E_POINTER, "ActivateSpatialAudioStream post-CB RO out hr=0x%lx", (unsigned long)hr);
                CHECK(ph.refs == 1, "ActivateSpatialAudioStream rollback notify refs=%ld", (long)ph.refs);
                VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
                CloseHandle(ev);
                sac->lpVtbl->Release(sac);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

/* ==================================================================
 * H16C-10 + H16C-9 (DSound SetFX): fx_inflight ExitThread & release_fx_slots SEH
 * ================================================================== */
typedef struct {
    IMediaObject dmo;
    IMediaObjectInPlace_ inplace;
    LONG refs;
    volatile LONG throw_on_release;
    volatile LONG exit_on_release;
    volatile LONG exit_in_process;
    void *protect_page_on_qi;
    HANDLE proc_ev;
} MockDmo;

static MockDmo *mdmo_from_ip(IMediaObjectInPlace_ *p) { return (MockDmo *)((char *)p - offsetof(MockDmo, inplace)); }
static HRESULT STDMETHODCALLTYPE mdmo_qi(IMediaObject *This, REFIID iid, void **out)
{
    MockDmo *m = (MockDmo *)This;
    if (m->protect_page_on_qi) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_page_on_qi, 4096, PAGE_READONLY, &oldp);
        m->protect_page_on_qi = NULL;
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaObject)) { *out = &m->dmo; InterlockedIncrement(&m->refs); return S_OK; }
    if (IsEqualIID(iid, &IID_IMediaObjectInPlace_)) { *out = &m->inplace; InterlockedIncrement(&m->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mdmo_addref(IMediaObject *This) { return InterlockedIncrement(&((MockDmo *)This)->refs); }
static ULONG STDMETHODCALLTYPE mdmo_release(IMediaObject *This)
{
    MockDmo *m = (MockDmo *)This;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->exit_on_release && InterlockedExchange(&m->exit_on_release, 0))
        ExitThread(0x16CEu);
    if (m->throw_on_release && InterlockedExchange(&m->throw_on_release, 0))
        RaiseException(EXC_H16C_SEH, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mdmo_settype(IMediaObject *This, DWORD idx, const DMO_MEDIA_TYPE *pmt, DWORD fl) { (void)This; (void)idx; (void)pmt; (void)fl; return S_OK; }
static HRESULT STDMETHODCALLTYPE mdmo_flush(IMediaObject *This) { (void)This; return S_OK; }
static IMediaObjectVtbl mdmo_vtbl = {
    .QueryInterface = mdmo_qi,
    .AddRef = mdmo_addref,
    .Release = mdmo_release,
    .SetInputType = mdmo_settype,
    .SetOutputType = mdmo_settype,
    .Flush = mdmo_flush,
};

static HRESULT STDMETHODCALLTYPE mdip_qi(IMediaObjectInPlace_ *This, REFIID iid, void **out) { return mdmo_qi(&mdmo_from_ip(This)->dmo, iid, out); }
static ULONG STDMETHODCALLTYPE mdip_addref(IMediaObjectInPlace_ *This) { return mdmo_addref(&mdmo_from_ip(This)->dmo); }
static ULONG STDMETHODCALLTYPE mdip_release(IMediaObjectInPlace_ *This) { return mdmo_release(&mdmo_from_ip(This)->dmo); }
static HRESULT STDMETHODCALLTYPE mdip_proc(IMediaObjectInPlace_ *This, ULONG sz, BYTE *data, int64_t t, DWORD fl)
{
    MockDmo *m = mdmo_from_ip(This);
    (void)sz; (void)data; (void)t; (void)fl;
    if (m->proc_ev) SetEvent(m->proc_ev);
    if (m->exit_in_process && InterlockedExchange(&m->exit_in_process, 0))
        ExitThread(0);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mdip_clone(IMediaObjectInPlace_ *This, IMediaObjectInPlace_ **out) { (void)This; *out = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mdip_lat(IMediaObjectInPlace_ *This, int64_t *l) { (void)This; *l = 0; return S_OK; }
static const IMediaObjectInPlaceVtbl_ mdip_vtbl = { mdip_qi, mdip_addref, mdip_release, mdip_proc, mdip_clone, mdip_lat };

typedef struct { IClassFactory iface; MockDmo *dmo; } MockDmoCF;
static HRESULT STDMETHODCALLTYPE mdcf_qi(IClassFactory *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mdcf_ar(IClassFactory *This) { (void)This; return 2; }
static ULONG STDMETHODCALLTYPE mdcf_rel(IClassFactory *This) { (void)This; return 1; }
static HRESULT STDMETHODCALLTYPE mdcf_ci(IClassFactory *This, IUnknown *outer, REFIID iid, void **out)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    return mdmo_qi(&((MockDmoCF *)This)->dmo->dmo, iid, out);
}
static HRESULT STDMETHODCALLTYPE mdcf_ls(IClassFactory *This, BOOL f) { (void)This; (void)f; return S_OK; }
static IClassFactoryVtbl mdcf_vtbl = { mdcf_qi, mdcf_ar, mdcf_rel, mdcf_ci, mdcf_ls };

static void call_setfx_zero(void *p) { IDirectSoundBuffer8_SetFX((IDirectSoundBuffer8 *)p, 0, NULL, NULL); }
static DWORD WINAPI setfx_wait_thread(void *p)
{
    HRESULT hr = IDirectSoundBuffer8_SetFX((IDirectSoundBuffer8 *)p, 0, NULL, NULL);
    return (DWORD)hr;
}

static void test_h16c10_dsound_fx_seh(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    NEED(hds != NULL, "LoadLibrary dsound.dll");
    typedef HRESULT (WINAPI *dsc8_t)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    dsc8_t dsc8 = (dsc8_t)GetProcAddress(hds, "DirectSoundCreate8");
    NEED(dsc8 != NULL, "DirectSoundCreate8");

    MockDmo d1 = { { &mdmo_vtbl }, { &mdip_vtbl }, 1, 0, 0, 0, NULL, NULL };
    MockDmo d2 = { { &mdmo_vtbl }, { &mdip_vtbl }, 1, 0, 0, 0, NULL, NULL };
    MockDmo d3 = { { &mdmo_vtbl }, { &mdip_vtbl }, 1, 0, 0, 1, NULL, CreateEventW(NULL, TRUE, FALSE, NULL) };
    MockDmo d4 = { { &mdmo_vtbl }, { &mdip_vtbl }, 1, 0, 0, 0, NULL, NULL };
    MockDmoCF cf1 = { { &mdcf_vtbl }, &d1 }, cf2 = { { &mdcf_vtbl }, &d2 };
    MockDmoCF cf3 = { { &mdcf_vtbl }, &d3 }, cf4 = { { &mdcf_vtbl }, &d4 };
    DWORD ck1 = 0, ck2 = 0, ck3 = 0, ck4 = 0;
    CoRegisterClassObject(&CLSID_TestDmoH16C_1, (IUnknown *)&cf1.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck1);
    CoRegisterClassObject(&CLSID_TestDmoH16C_2, (IUnknown *)&cf2.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck2);
    CoRegisterClassObject(&CLSID_TestDmoH16C_3, (IUnknown *)&cf3.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck3);
    CoRegisterClassObject(&CLSID_TestDmoH16C_4, (IUnknown *)&cf4.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck4);

    IDirectSound8 *ds = NULL;
    HRESULT hr = dsc8(NULL, &ds, NULL);
    NEED(hr == DS_OK && ds, "DirectSoundCreate8 hr=0x%lx", (unsigned long)hr);
    IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    DSBUFFERDESC bd;
    memset(&bd, 0, sizeof(bd));
    bd.dwSize = sizeof(bd);
    bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
    bd.dwBufferBytes = 48000 * 4 / 2;
    bd.lpwfxFormat = &wf;

    IDirectSoundBuffer *b = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &b, NULL);
    NEED(hr == DS_OK && b, "CreateSoundBuffer hr=0x%lx", (unsigned long)hr);
    hr = IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
    NEED(hr == DS_OK && b8, "QI IDirectSoundBuffer8");

    /* Part 1 (H16C-9): SetFX post-AppCall RO results buffer */
    BYTE *ro_res = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    d4.protect_page_on_qi = ro_res;
    DSEFFECTDESC ed_ro = { sizeof(DSEFFECTDESC), 0, CLSID_TestDmoH16C_4, 0, 0 };
    hr = IDirectSoundBuffer8_SetFX(b8, 1, &ed_ro, (DWORD *)ro_res);
    CHECK(hr == DSERR_INVALIDPARAM, "SetFX post-CB RO results hr=0x%lx", (unsigned long)hr);
    CHECK(d4.refs == 1, "SetFX post-CB RO results leaked d4: refs=%ld", (long)d4.refs);
    VirtualFree(ro_res, 0, MEM_RELEASE);

    /* Part 2 (H16C-10b): SetFX release_fx_slots SEH unwind drains ALL remaining DMOs */
    DSEFFECTDESC eds[2] = {
        { sizeof(DSEFFECTDESC), 0, CLSID_TestDmoH16C_1, 0, 0 },
        { sizeof(DSEFFECTDESC), 0, CLSID_TestDmoH16C_2, 0, 0 },
    };
    DWORD res[2] = { 0, 0 };
    hr = IDirectSoundBuffer8_SetFX(b8, 2, eds, res);
    CHECK(hr == DS_OK && d1.refs > 1 && d2.refs > 1, "SetFX 2 DMOs hr=0x%lx r1=%ld r2=%ld", (unsigned long)hr, (long)d1.refs, (long)d2.refs);
    /* Make BOTH d1 and d2 throw once on Release so whichever order release_fx_slots iterates, the other MUST still be released! */
    d2.throw_on_release = 1;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_setfx_zero, b8, &sn);
    CHECK(caught == 1 && sn.code == EXC_H16C_SEH, "SetFX release SEH caught=%d", caught);
    CHECK(d1.refs == 1 && d2.refs == 1, "SetFX SEH unwind leaked DMO: d1.refs=%ld d2.refs=%ld", (long)d1.refs, (long)d2.refs);

    /* Part 2b (R1 finding #1): ExitThread inside DMO #2 Release() MUST NOT call DMO #1 Release() in at_end=true unwind */
    hr = IDirectSoundBuffer8_SetFX(b8, 2, eds, res);
    CHECK(hr == DS_OK && d1.refs > 1 && d2.refs > 1, "SetFX 2 DMOs (ExitThread test) hr=0x%lx", (unsigned long)hr);
    LONG d1_refs_before_exit = d1.refs;
    d2.exit_on_release = 1;
    HANDLE eth = CreateThread(NULL, 0, setfx_wait_thread, b8, 0, NULL);
    NEED(eth != NULL, "CreateThread SetFX ExitThread");
    DWORD ew = WaitForSingleObject(eth, 1500);
    DWORD eec = 0;
    GetExitCodeThread(eth, &eec);
    CloseHandle(eth);
    CHECK(ew == WAIT_OBJECT_0 && eec == 0x16CEu, "SetFX ExitThread exited cleanly w=%lu ec=0x%lx", (unsigned long)ew, (unsigned long)eec);
    CHECK(d1.refs == d1_refs_before_exit, "at_end=true unwind must NOT call guest COM Release on remaining DMO: before=%ld after=%ld", (long)d1_refs_before_exit, (long)d1.refs);
    d1.refs = 1; d2.refs = 1;

    /* Part 3 (H16C-10a): Device::run_app_fx ExitThread must clear fx_inflight so SetFX never deadlocks */
    DSEFFECTDESC ed3 = { sizeof(DSEFFECTDESC), 0, CLSID_TestDmoH16C_3, 0, 0 };
    DWORD res3 = 0;
    hr = IDirectSoundBuffer8_SetFX(b8, 1, &ed3, &res3);
    CHECK(hr == DS_OK, "SetFX d3 hr=0x%lx", (unsigned long)hr);
    IDirectSoundBuffer8_Play(b8, 0, 0, DSBPLAY_LOOPING);
    DWORD w = WaitForSingleObject(d3.proc_ev, 1500);
    CHECK(w == WAIT_OBJECT_0, "d3 Process ran w=%lu", (unsigned long)w);
    Sleep(30);
    IDirectSoundBuffer8_Stop(b8);
    HANDLE th = CreateThread(NULL, 0, setfx_wait_thread, b8, 0, NULL);
    NEED(th != NULL, "CreateThread SetFX");
    w = WaitForSingleObject(th, 1500);
    CHECK(w == WAIT_OBJECT_0, "SetFX after run_app_fx ExitThread did not deadlock (w=%lu)", (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CHECK((HRESULT)ec == DS_OK, "SetFX after run_app_fx ExitThread hr=0x%lx", (unsigned long)ec);
    }
    CloseHandle(th);

    IDirectSoundBuffer8_Release(b8);
    IDirectSoundBuffer_Release(b);
    IDirectSound8_Release(ds);
    CloseHandle(d3.proc_ev);
    if (ck1) CoRevokeClassObject(ck1);
    if (ck2) CoRevokeClassObject(ck2);
    if (ck3) CoRevokeClassObject(ck3);
    if (ck4) CoRevokeClassObject(ck4);
}

/* ==================================================================
 * H16C-11: winmm_wave WOM_CLOSE / WIM_CLOSE SEH unwind handle leak
 * ================================================================== */
static void CALLBACK wave_seh_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_CLOSE || msg == WIM_CLOSE)
        RaiseException(EXC_H16C_SEH, 0, 0, NULL);
}
static void do_waveout_close(void *p) { waveOutClose((HWAVEOUT)p); }
static void do_wavein_close(void *p) { waveInClose((HWAVEIN)p); }

static void test_h16c11_wave_close_seh_leak(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    DWORD h_before = 0, h_after = 0;
    /* Warmup */
    for (int i = 0; i < 2; i++) {
        HWAVEOUT hwo = NULL;
        if (waveOutOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)wave_seh_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR) {
            struct seh_node sn = { 0, 0 };
            seh_call(do_waveout_close, hwo, &sn);
        }
    }
    GetProcessHandleCount(GetCurrentProcess(), &h_before);
    for (int i = 0; i < 10; i++) {
        HWAVEOUT hwo = NULL;
        MMRESULT r = waveOutOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)wave_seh_cb, 0, CALLBACK_FUNCTION);
        NEED(r == MMSYSERR_NOERROR, "waveOutOpen r=%u", r);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(do_waveout_close, hwo, &sn);
        CHECK(caught == 1 && sn.code == EXC_H16C_SEH, "WOM_CLOSE SEH caught=%d", caught);
    }
    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    CHECK((int)(h_after - h_before) <= 2, "waveOutClose SEH leaked handles: before=%lu after=%lu", (unsigned long)h_before, (unsigned long)h_after);

    if (waveInGetNumDevs() > 0) {
        GetProcessHandleCount(GetCurrentProcess(), &h_before);
        for (int i = 0; i < 8; i++) {
            HWAVEIN hwi = NULL;
            MMRESULT r = waveInOpen(&hwi, WAVE_MAPPER, &wf, (DWORD_PTR)wave_seh_cb, 0, CALLBACK_FUNCTION);
            if (r != MMSYSERR_NOERROR) break;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(do_wavein_close, hwi, &sn);
            CHECK(caught == 1 && sn.code == EXC_H16C_SEH, "WIM_CLOSE SEH caught=%d", caught);
        }
        GetProcessHandleCount(GetCurrentProcess(), &h_after);
        CHECK((int)(h_after - h_before) <= 2, "waveInClose SEH leaked handles: before=%lu after=%lu", (unsigned long)h_before, (unsigned long)h_after);
    }
}

/* ==================================================================
 * H16C-7: waveOutReset vs worker ctrl_lock race
 * ================================================================== */
static volatile LONG g_after_reset;
static volatile LONG g_late_wom_done;
static void CALLBACK wave_reset_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE && InterlockedCompareExchange(&g_after_reset, 0, 0) != 0)
        InterlockedIncrement(&g_late_wom_done);
}
static void test_h16c7_waveout_reset_race(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    HWAVEOUT hwo = NULL;
    MMRESULT r = waveOutOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)wave_reset_cb, 0, CALLBACK_FUNCTION);
    NEED(r == MMSYSERR_NOERROR, "waveOutOpen r=%u", r);
    BYTE pcm[4096];
    memset(pcm, 0, sizeof(pcm));
    WAVEHDR hdrs[4];
    for (int i = 0; i < 4; i++) {
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].lpData = (LPSTR)pcm;
        hdrs[i].dwBufferLength = sizeof(pcm);
        waveOutPrepareHeader(hwo, &hdrs[i], sizeof(hdrs[i]));
    }
    g_late_wom_done = 0;
    for (int iter = 0; iter < 15; iter++) {
        InterlockedExchange(&g_after_reset, 0);
        for (int i = 0; i < 4; i++) waveOutWrite(hwo, &hdrs[i], sizeof(hdrs[i]));
        Sleep(2);
        waveOutReset(hwo);
        InterlockedExchange(&g_after_reset, 1);
        Sleep(8);
    }
    CHECK(g_late_wom_done == 0, "late WOM_DONE after waveOutReset: %ld", (long)g_late_wom_done);
    for (int i = 0; i < 4; i++) waveOutUnprepareHeader(hwo, &hdrs[i], sizeof(hdrs[i]));
    waveOutClose(hwo);
}

/* ==================================================================
 * H16C-5: X3DAudioCalculate curve TOCTOU
 * ================================================================== */
struct x3d_race_ctx {
    volatile LONG stop;
    X3DAUDIO_DISTANCE_CURVE curve;
    X3DAUDIO_DISTANCE_CURVE_POINT pts[4];
};
static DWORD WINAPI x3d_racer(void *p)
{
    struct x3d_race_ctx *c = (struct x3d_race_ctx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->curve.PointCount = 0xFFFFFFFFu;
        c->curve.pPoints = (X3DAUDIO_DISTANCE_CURVE_POINT *)(uintptr_t)0x1000;
        c->curve.pPoints = c->pts;
        c->curve.PointCount = 4;
    }
    return 0;
}
static void test_h16c5_x3daudio_curve_toctou(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    NEED(hxa != NULL, "xaudio2_9.dll");
    typedef HRESULT (__cdecl *x3di_t)(UINT32, float, X3DAUDIO_HANDLE);
    typedef void (__cdecl *x3dc_t)(const X3DAUDIO_HANDLE, const X3DAUDIO_LISTENER *, const X3DAUDIO_EMITTER *, UINT32, X3DAUDIO_DSP_SETTINGS *);
    x3di_t x3di = (x3di_t)GetProcAddress(hxa, "X3DAudioInitialize");
    x3dc_t x3dc = (x3dc_t)GetProcAddress(hxa, "X3DAudioCalculate");
    NEED(x3di && x3dc, "X3DAudio exports");
    X3DAUDIO_HANDLE h;
    NEED(x3di(3, 343.5f, h) == S_OK, "X3DAudioInitialize");

    struct x3d_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pts[0].Distance = 0.0f; ctx.pts[0].DSPSetting = 1.0f;
    ctx.pts[1].Distance = 0.5f; ctx.pts[1].DSPSetting = 0.5f;
    ctx.pts[2].Distance = 1.0f; ctx.pts[2].DSPSetting = 0.1f;
    ctx.pts[3].Distance = 2.0f; ctx.pts[3].DSPSetting = 0.0f;
    ctx.curve.pPoints = ctx.pts;
    ctx.curve.PointCount = 4;

    X3DAUDIO_LISTENER l;
    X3DAUDIO_EMITTER e;
    X3DAUDIO_DSP_SETTINGS dsp;
    float mat[4] = { 0 };
    memset(&l, 0, sizeof(l)); l.OrientFront.z = 1.0f; l.OrientTop.y = 1.0f;
    memset(&e, 0, sizeof(e)); e.OrientFront.z = 1.0f; e.OrientTop.y = 1.0f; e.Position.x = 1.0f;
    e.ChannelCount = 1; e.CurveDistanceScaler = 1.0f;
    e.pVolumeCurve = &ctx.curve;
    e.pLFECurve = &ctx.curve;
    e.pLPFDirectCurve = &ctx.curve;
    e.pLPFReverbCurve = &ctx.curve;
    e.pReverbCurve = &ctx.curve;
    memset(&dsp, 0, sizeof(dsp));
    dsp.SrcChannelCount = 1; dsp.DstChannelCount = 2; dsp.pMatrixCoefficients = mat;

    HANDLE th = CreateThread(NULL, 0, x3d_racer, &ctx, 0, NULL);
    NEED(th != NULL, "x3d_racer thread");
    for (int i = 0; i < 4000; i++)
        x3dc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_LPF_DIRECT | X3DAUDIO_CALCULATE_LPF_REVERB | X3DAUDIO_CALCULATE_REVERB, &dsp);
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CHECK(dsp.EmitterToListenerDistance > 0.9f && dsp.EmitterToListenerDistance < 1.1f, "X3DAudioCalculate distance ok");
}

/* ==================================================================
 * H16C-14: winmm_midi midiOutLongMsg post-CB raw write + winmm_mci MCI_SOUND
 * ================================================================== */
static void *g_midi_ro_page;
static void CALLBACK midi_in_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == MIM_LONGDATA && g_midi_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(g_midi_ro_page, 4096, PAGE_READONLY, &oldp);
        g_midi_ro_page = NULL;
    }
}

static void test_h16c14_midi_and_mci(void)
{
    UINT nin = midiInGetNumDevs(), nout = midiOutGetNumDevs();
    UINT vin = (UINT)-1, vout = (UINT)-1;
    for (UINT i = 0; i < nin; i++) {
        MIDIINCAPSA c;
        if (midiInGetDevCapsA(i, &c, sizeof(c)) == MMSYSERR_NOERROR && strstr(c.szPname, "Virtual")) { vin = i; break; }
    }
    for (UINT i = 0; i < nout; i++) {
        MIDIOUTCAPSA c;
        if (midiOutGetDevCapsA(i, &c, sizeof(c)) == MMSYSERR_NOERROR && strstr(c.szPname, "Virtual")) { vout = i; break; }
    }
    CHECK(vin != (UINT)-1 && vout != (UINT)-1, "found virtual MIDI ports in=%u out=%u", vin, vout);
    if (vin != (UINT)-1 && vout != (UINT)-1) {
        HMIDIIN hmi = NULL;
        HMIDIOUT hmo = NULL;
        if (midiInOpen(&hmi, vin, (DWORD_PTR)midi_in_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR &&
            midiOutOpen(&hmo, vout, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR) {
            BYTE in_buf[32] = { 0 };
            MIDIHDR ih;
            memset(&ih, 0, sizeof(ih));
            ih.lpData = (LPSTR)in_buf;
            ih.dwBufferLength = sizeof(in_buf);
            midiInPrepareHeader(hmi, &ih, sizeof(ih));
            midiInAddBuffer(hmi, &ih, sizeof(ih));
            midiInStart(hmi);

            BYTE *hdr_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            NEED(hdr_page != NULL, "VirtualAlloc MIDI hdr page");
            MIDIHDR *oh = (MIDIHDR *)hdr_page;
            BYTE sysex[4] = { 0xF0, 0x7E, 0x01, 0xF7 };
            oh->lpData = (LPSTR)sysex;
            oh->dwBufferLength = sizeof(sysex);
            midiOutPrepareHeader(hmo, oh, sizeof(*oh));
            g_midi_ro_page = hdr_page;
            MMRESULT r = midiOutLongMsg(hmo, oh, sizeof(*oh));
            CHECK(r == MMSYSERR_NOERROR && g_midi_ro_page == NULL, "midiOutLongMsg survived post-CB RO hdr: r=%u", r);
            DWORD oldp = 0;
            VirtualProtect(hdr_page, 4096, PAGE_READWRITE, &oldp);
            midiOutUnprepareHeader(hmo, oh, sizeof(*oh));
            VirtualFree(hdr_page, 0, MEM_RELEASE);
            midiInReset(hmi);
            midiInUnprepareHeader(hmi, &ih, sizeof(ih));
            midiInClose(hmi);
            midiOutClose(hmo);
        }
    }

    /* MCI_SOUND basic sanity (non-blocking with MCI_WAIT) */
#ifndef MCI_SOUND
#define MCI_SOUND 0x0812
#endif
    MCI_GENERIC_PARMS gp = { 0 };
    MCIERROR me = mciSendCommandW(0, MCI_SOUND, MCI_WAIT, (DWORD_PTR)&gp);
    CHECK(me == 0, "MCI_SOUND MCI_WAIT err=%lu", (unsigned long)me);
}

typedef struct IMFMediaBuffer_ IMFMediaBuffer_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMFMediaBuffer_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMFMediaBuffer_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IMFMediaBuffer_ *);
    HRESULT (STDMETHODCALLTYPE *Lock)(IMFMediaBuffer_ *, BYTE **, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Unlock)(IMFMediaBuffer_ *);
    HRESULT (STDMETHODCALLTYPE *GetCurrentLength)(IMFMediaBuffer_ *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *SetCurrentLength)(IMFMediaBuffer_ *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetMaxLength)(IMFMediaBuffer_ *, DWORD *);
} IMFMediaBufferVtbl_;
struct IMFMediaBuffer_ { const IMFMediaBufferVtbl_ *lpVtbl; };

/* ==================================================================
 * SIB-H16F-2: XAudio2 SubmitSourceBuffer accepts host-heap MF buffers on non-LAA i386
 * ================================================================== */
static void test_sib_h16f2_xaudio2_nonlaa_buf(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    NEED(hmf && hxa, "load mfplat.dll & xaudio2_9.dll");
    typedef HRESULT (WINAPI *mfcb_t)(DWORD, IMFMediaBuffer_ **);
    typedef HRESULT (WINAPI *xa2c_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    mfcb_t mfcb = (mfcb_t)GetProcAddress(hmf, "MFCreateMemoryBuffer");
    xa2c_t xa2c = (xa2c_t)GetProcAddress(hxa, "XAudio2Create");
    NEED(mfcb && xa2c, "MFCreateMemoryBuffer & XAudio2Create");

    IMFMediaBuffer_ *mb = NULL;
    HRESULT hr = mfcb(4 * 1024 * 1024, &mb);
    NEED(hr == S_OK && mb, "MFCreateMemoryBuffer hr=0x%lx", (unsigned long)hr);
    BYTE *ptr = NULL;
    DWORD maxl = 0, curl = 0;
    hr = mb->lpVtbl->Lock(mb, &ptr, &maxl, &curl);
    NEED(hr == S_OK && ptr, "IMFMediaBuffer::Lock hr=0x%lx", (unsigned long)hr);
    memset(ptr, 0, 1024);

    IXAudio2 *xa = NULL;
    hr = xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    NEED(hr == S_OK && xa, "XAudio2Create hr=0x%lx", (unsigned long)hr);
    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    NEED(hr == S_OK && mv, "CreateMasteringVoice hr=0x%lx", (unsigned long)hr);
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IXAudio2SourceVoice *sv = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, NULL);
    NEED(hr == S_OK && sv, "CreateSourceVoice hr=0x%lx", (unsigned long)hr);

    XAUDIO2_BUFFER xb;
    memset(&xb, 0, sizeof(xb));
    xb.AudioBytes = 1024;
    xb.pAudioData = ptr;
    xb.Flags = XAUDIO2_END_OF_STREAM;
    hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &xb, NULL);
    CHECK(hr == S_OK, "SubmitSourceBuffer with MFCreateMemoryBuffer ptr=%p hr=0x%lx", (void *)ptr, (unsigned long)hr);

    /* Also check GetVolume/GetFrequencyRatio/GetState into MF host buffer */
    float *fvol = (float *)ptr;
    *fvol = -1.0f;
    IXAudio2Voice_GetVolume((IXAudio2Voice *)sv, fvol);
    CHECK(*fvol >= 0.0f, "GetVolume into MF host buffer wrote %f", *fvol);

    IXAudio2SourceVoice_FlushSourceBuffers(sv);
    IXAudio2Voice_DestroyVoice((IXAudio2Voice *)sv);
    IXAudio2Voice_DestroyVoice((IXAudio2Voice *)mv);
    IXAudio2_Release(xa);
    mb->lpVtbl->Unlock(mb);
    mb->lpVtbl->Release(mb);
}

/* ==================================================================
 * H16C-1: Small-stack guard-page safety for Reverb::Process, ActivateAudioInterfaceAsync, PlaySoundW
 * ================================================================== */
static DWORD WINAPI small_stack_worker(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* 1. Reverb::Process */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (WINAPI *rev_t)(IUnknown **);
        rev_t cr = (rev_t)GetProcAddress(hxa, "XAudio2CreateReverb");
        IUnknown *unk = NULL;
        if (cr && cr(&unk) == S_OK && unk) {
            IXAPO *xapo = NULL;
            if (IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo) {
                WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
                XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 64 };
                if (IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK) {
                    float in[128] = { 0 }, out[128] = { 0 };
                    XAPO_PROCESS_BUFFER_PARAMETERS ib = { in, XAPO_BUFFER_VALID, 64 };
                    XAPO_PROCESS_BUFFER_PARAMETERS ob = { out, XAPO_BUFFER_VALID, 64 };
                    IXAPO_Process(xapo, 1, &ib, 1, &ob, TRUE);
                    IXAPO_UnlockForProcess(xapo);
                }
                IXAPO_Release(xapo);
            }
            IUnknown_Release(unk);
        }
    }

    /* 2. ActivateAudioInterfaceAsync (exercises path reading without 8 KiB stack buf) */
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    if (hmm) {
        typedef HRESULT (WINAPI *aaia_t)(LPCWSTR, REFIID, PROPVARIANT *, IUnknown *, IUnknown **);
        aaia_t aaia = (aaia_t)GetProcAddress(hmm, "ActivateAudioInterfaceAsync");
        if (aaia) {
            IUnknown *op = NULL;
            aaia(L"bad_id", &IID_IAudioClient, NULL, NULL, &op);
        }
    }

    /* 3. PlaySoundW(SND_FILENAME | SND_NODEFAULT) (exercises read_file without 10 KiB stack buf) */
    PlaySoundW(L"nonexistent_h16c1_small_stack_probe.wav", NULL, SND_FILENAME | SND_NODEFAULT);

    CoUninitialize();
    return 0x16C1u;
}

static void test_h16c1_small_stack_guard(void)
{
    /* Fresh thread with 4 KiB initial commit / 64 KiB reserve: an >= 8 KiB unprobed frame skips PAGE_GUARD -> AV! */
    HANDLE th = CreateThread(NULL, 65536, small_stack_worker, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    NEED(th != NULL, "CreateThread small stack");
    DWORD w = WaitForSingleObject(th, 3000);
    DWORD ec = 0;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    CHECK(w == WAIT_OBJECT_0 && ec == 0x16C1u, "small_stack_worker survived guard page: w=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    if (!only || !strcmp(only, "h16c1"))  test_h16c1_small_stack_guard();
    if (!only || !strcmp(only, "h16c12")) test_h16c12_audio_probes();
    if (!only || !strcmp(only, "h16c6"))  test_h16c6_com_nx_and_connect_seh();
    if (!only || !strcmp(only, "h16c3"))  test_h16c3_selfpin_reentrant_release();
    if (!only || !strcmp(only, "h16c8"))  test_h16c8_notify_main_recovery();
    if (!only || !strcmp(only, "h16c9"))  test_h16c9_post_appcall_writes();
    if (!only || !strcmp(only, "h16c10")) test_h16c10_dsound_fx_seh();
    if (!only || !strcmp(only, "h16c11")) test_h16c11_wave_close_seh_leak();
    if (!only || !strcmp(only, "h16c7"))  test_h16c7_waveout_reset_race();
    if (!only || !strcmp(only, "h16c5"))  test_h16c5_x3daudio_curve_toctou();
    if (!only || !strcmp(only, "h16c14")) test_h16c14_midi_and_mci();
    if (!only || !strcmp(only, "h16f2"))  test_sib_h16f2_xaudio2_nonlaa_buf();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_H16C_AUD_1440 FAILED (%d fails / %d checks)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H16C_AUD_1440 OK (%d checks)\n", g_checks);
    return 0;
}
