/* Regression test for Bug Hunt 45 P0 audio/dsound_fx/xaudio2 fixes:
 *   - H45-MA-05 (src/audio.cpp): EndpointTopology/Connector/Part/MMDevice/DeviceCollection
 *     RO/PAGE_NOACCESS out-pointer probes, StackGuid (<2 GiB on non-LAA i386), DSGuidBag,
 *     and under-lock STL OOM-guarded paths (PropertyStore, SessionControl, EnumAudioEndpoints).
 *   - H45-MA-01 (src/dsound_fx.cpp): app_dmo_create stages DMO_MEDIA_TYPE::pbFormat in
 *     <2 GiB tt_heap_alloc under UnwindUndo and passes StackGuid CLSID/IIDs into
 *     CoCreateInstance / SetInputType / SetOutputType / QueryInterface, with clean SEH unwind.
 *   - H45-MA-06 (src/xaudio2_internal.h, src/xaudio2_voice.cpp): FxHold::drop re-arms
 *     UnwindUndo and drains back-to-front across nested SEH unwinds in UnlockForProcess /
 *     Release / IXAPOParameters::Release without leaking box, locks, or COM refs; and
 *     build_and_lock_fx pre-grows nfx safely via tt::try_vec_grow.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <dsound.h>
#include <dmo.h>
#include <xaudio2.h>
#include <xapo.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0, g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H45_FX 0xE0004506u

/* ---- Dual-arch SEH unwind helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

/* ==================================================================
 * 1. H45-MA-05: audio.cpp COM probes, StackGuid, & under-lock paths
 * ================================================================== */
DEFINE_GUID(IID_IDeviceTopology_, 0x2A07407E, 0x6497, 0x4A18, 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F);
DEFINE_GUID(IID_IConnector_,      0x9C2C4058, 0x23F5, 0x41DE, 0x87, 0x7A, 0xDF, 0x3A, 0xF2, 0x36, 0xA0, 0x9E);
DEFINE_GUID(IID_IPart_,           0xAE2DE0E4, 0x5BCA, 0x4F2D, 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9);
DEFINE_GUID(IID_IBaseFilter_,     0x56A86895, 0x0AD4, 0x11CE, 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70);

typedef struct MyTopo MyTopo;
typedef struct MyConn MyConn;
typedef struct MyPart MyPart;

struct MyConnVtbl {
    HRESULT (WINAPI *QueryInterface)(MyConn *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyConn *);
    ULONG   (WINAPI *Release)(MyConn *);
    HRESULT (WINAPI *GetType)(MyConn *, int *);
    HRESULT (WINAPI *GetDataFlow)(MyConn *, int *);
    HRESULT (WINAPI *ConnectTo)(MyConn *, MyConn *);
    HRESULT (WINAPI *Disconnect)(MyConn *);
    HRESULT (WINAPI *IsConnected)(MyConn *, BOOL *);
    HRESULT (WINAPI *GetConnectedTo)(MyConn *, MyConn **);
    HRESULT (WINAPI *GetConnectorIdConnectedTo)(MyConn *, LPWSTR *);
    HRESULT (WINAPI *GetDeviceIdConnectedTo)(MyConn *, LPWSTR *);
};
struct MyConn { const struct MyConnVtbl *lpVtbl; };

struct MyPartVtbl {
    HRESULT (WINAPI *QueryInterface)(MyPart *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyPart *);
    ULONG   (WINAPI *Release)(MyPart *);
    HRESULT (WINAPI *GetName)(MyPart *, LPWSTR *);
    HRESULT (WINAPI *GetLocalId)(MyPart *, UINT *);
    HRESULT (WINAPI *GetGlobalId)(MyPart *, LPWSTR *);
    HRESULT (WINAPI *GetPartType)(MyPart *, int *);
    HRESULT (WINAPI *GetSubType)(MyPart *, GUID *);
    HRESULT (WINAPI *GetControlInterfaceCount)(MyPart *, UINT *);
    HRESULT (WINAPI *GetControlInterface)(MyPart *, UINT, IUnknown **);
    HRESULT (WINAPI *EnumPartsIncoming)(MyPart *, IUnknown **);
    HRESULT (WINAPI *EnumPartsOutgoing)(MyPart *, IUnknown **);
    HRESULT (WINAPI *GetTopologyObject)(MyPart *, MyTopo **);
    HRESULT (WINAPI *Activate)(MyPart *, DWORD, REFIID, void **);
    HRESULT (WINAPI *RegisterControlChangeCallback)(MyPart *, REFIID, IUnknown *);
    HRESULT (WINAPI *UnregisterControlChangeCallback)(MyPart *, IUnknown *);
};
struct MyPart { const struct MyPartVtbl *lpVtbl; };

struct MyTopoVtbl {
    HRESULT (WINAPI *QueryInterface)(MyTopo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyTopo *);
    ULONG   (WINAPI *Release)(MyTopo *);
    HRESULT (WINAPI *GetConnectorCount)(MyTopo *, UINT *);
    HRESULT (WINAPI *GetConnector)(MyTopo *, UINT, MyConn **);
    HRESULT (WINAPI *GetSubunitCount)(MyTopo *, UINT *);
    HRESULT (WINAPI *GetSubunit)(MyTopo *, UINT, IUnknown **);
    HRESULT (WINAPI *GetPartById)(MyTopo *, UINT, MyPart **);
    HRESULT (WINAPI *GetDeviceId)(MyTopo *, LPWSTR *);
    HRESULT (WINAPI *GetSignalPath)(MyTopo *, MyPart *, MyPart *, BOOL, IUnknown **);
};
struct MyTopo { const struct MyTopoVtbl *lpVtbl; };

static uintptr_t g_con_qi_addr = 0, g_part_qi_addr = 0;
static HRESULT WINAPI fake_con_QI(MyConn *s, REFIID riid, void **out)
{
    g_con_qi_addr = (uintptr_t)riid;
    if (IsEqualGUID(riid, &IID_IConnector_)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fake_con_Ref(MyConn *s) { (void)s; return 2; }
static HRESULT WINAPI fake_con_GetType(MyConn *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI fake_con_GetDataFlow(MyConn *s, int *f) { (void)s; *f = 1; return S_OK; }
static const struct MyConnVtbl g_fake_con_vtbl = {
    fake_con_QI, fake_con_Ref, fake_con_Ref, fake_con_GetType, fake_con_GetDataFlow,
    NULL, NULL, NULL, NULL, NULL, NULL
};
static MyConn g_fake_con = { &g_fake_con_vtbl };

static HRESULT WINAPI fake_part_QI(MyPart *s, REFIID riid, void **out)
{
    g_part_qi_addr = (uintptr_t)riid;
    if (IsEqualGUID(riid, &IID_IPart_)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fake_part_Ref(MyPart *s) { (void)s; return 2; }
static const struct MyPartVtbl g_fake_part_vtbl = {
    fake_part_QI, fake_part_Ref, fake_part_Ref,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static MyPart g_fake_part = { &g_fake_part_vtbl };

static void test_audio_p0(BYTE *ro, BYTE *noacc)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    IMMDeviceCollection *coll = NULL;
    hr = IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &coll);
    CHECK(hr == S_OK && coll != NULL, "EnumAudioEndpoints hr=0x%lx", (unsigned long)hr);
    if (coll) {
        CHECK(IMMDeviceCollection_GetCount(coll, (UINT *)ro) == E_POINTER, "Collection::GetCount(ro)");
        CHECK(IMMDeviceCollection_GetCount(coll, (UINT *)noacc) == E_POINTER, "Collection::GetCount(noacc)");
        UINT cnt = 0;
        CHECK(IMMDeviceCollection_GetCount(coll, &cnt) == S_OK && cnt >= 1, "Collection::GetCount valid cnt=%u", cnt);
        CHECK(IMMDeviceCollection_Item(coll, 0, (IMMDevice **)ro) == E_POINTER, "Collection::Item(ro)");
        CHECK(IMMDeviceCollection_Item(coll, 0, (IMMDevice **)noacc) == E_POINTER, "Collection::Item(noacc)");

        IMMDevice *dev = NULL;
        hr = IMMDeviceCollection_Item(coll, 0, &dev);
        CHECK(hr == S_OK && dev != NULL, "Collection::Item(0) hr=0x%lx", (unsigned long)hr);
        if (dev) {
            CHECK(IMMDevice_GetId(dev, (LPWSTR *)ro) == E_POINTER, "MMDevice::GetId(ro)");
            CHECK(IMMDevice_GetState(dev, (DWORD *)noacc) == E_POINTER, "MMDevice::GetState(noacc)");
            CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, (IPropertyStore **)ro) == E_POINTER, "OpenPropertyStore(ro)");

            /* Exercise PropertyStore::GetValue under-lock string copy + valid read */
            IPropertyStore *ps = NULL;
            hr = IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
            CHECK(hr == S_OK && ps != NULL, "OpenPropertyStore valid hr=0x%lx", (unsigned long)hr);
            if (ps) {
                DWORD pcnt = 0;
                CHECK(IPropertyStore_GetCount(ps, &pcnt) == S_OK && pcnt > 0, "PropertyStore::GetCount pcnt=%lu", (unsigned long)pcnt);
                PROPERTYKEY pk = { { 0 } };
                if (IPropertyStore_GetAt(ps, 0, &pk) == S_OK) {
                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    CHECK(IPropertyStore_GetValue(ps, &pk, &pv) == S_OK, "PropertyStore::GetValue");
                    PropVariantClear(&pv);
                }
                IPropertyStore_Release(ps);
            }

            /* Exercise SessionControl under-lock display/icon paths + SessionEnumerator */
            IAudioSessionManager2 *sm = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
            CHECK(hr == S_OK && sm != NULL, "Activate(IAudioSessionManager2) hr=0x%lx", (unsigned long)hr);
            if (sm) {
                IAudioSessionControl *sc = NULL;
                hr = IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc);
                CHECK(hr == S_OK && sc != NULL, "GetAudioSessionControl hr=0x%lx", (unsigned long)hr);
                if (sc) {
                    CHECK(IAudioSessionControl_SetDisplayName(sc, L"H45TestSession", NULL) == S_OK, "SetDisplayName");
                    LPWSTR dn = NULL;
                    CHECK(IAudioSessionControl_GetDisplayName(sc, &dn) == S_OK && dn && wcscmp(dn, L"H45TestSession") == 0, "GetDisplayName");
                    if (dn) CoTaskMemFree(dn);
                    CHECK(IAudioSessionControl_SetIconPath(sc, L"C:\\test.ico", NULL) == S_OK, "SetIconPath");
                    LPWSTR ip = NULL;
                    CHECK(IAudioSessionControl_GetIconPath(sc, &ip) == S_OK && ip && wcscmp(ip, L"C:\\test.ico") == 0, "GetIconPath");
                    if (ip) CoTaskMemFree(ip);
                    IAudioSessionControl_Release(sc);
                }
                IAudioSessionEnumerator *se = NULL;
                hr = IAudioSessionManager2_GetSessionEnumerator(sm, &se);
                CHECK(hr == S_OK && se != NULL, "GetSessionEnumerator hr=0x%lx", (unsigned long)hr);
                if (se) IAudioSessionEnumerator_Release(se);
                IAudioSessionManager2_Release(sm);
            }

            /* Exercise Activate(IID_IBaseFilter) -> DSGuidBag::Read path */
            IUnknown *flt = NULL;
            hr = IMMDevice_Activate(dev, &IID_IBaseFilter_, CLSCTX_ALL, NULL, (void **)&flt);
            if (hr == S_OK && flt) IUnknown_Release(flt);

            /* EndpointTopology / Connector / Part RO probes + StackGuid */
            MyTopo *topo = NULL;
            hr = IMMDevice_Activate(dev, &IID_IDeviceTopology_, CLSCTX_ALL, NULL, (void **)&topo);
            CHECK(hr == S_OK && topo != NULL, "Activate(IDeviceTopology) hr=0x%lx", (unsigned long)hr);
            if (topo) {
                CHECK(topo->lpVtbl->GetConnectorCount(topo, (UINT *)ro) == E_POINTER, "Topo::GetConnectorCount(ro)");
                CHECK(topo->lpVtbl->GetDeviceId(topo, (LPWSTR *)noacc) == E_POINTER, "Topo::GetDeviceId(noacc)");
                IUnknown *plist = NULL;
                g_part_qi_addr = 0;
                hr = topo->lpVtbl->GetSignalPath(topo, &g_fake_part, &g_fake_part, FALSE, &plist);
                CHECK(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND), "Topo::GetSignalPath hr=0x%lx", (unsigned long)hr);
#if defined(_M_IX86) || defined(__i386__)
                CHECK(g_part_qi_addr != 0 && g_part_qi_addr < 0x80000000u, "GetSignalPath i386 riid=0x%lx", (unsigned long)g_part_qi_addr);
#endif
                MyConn *con = NULL;
                CHECK(topo->lpVtbl->GetConnector(topo, 0, &con) == S_OK && con, "Topo::GetConnector(0)");
                if (con) {
                    CHECK(con->lpVtbl->GetType(con, (int *)ro) == E_POINTER, "Conn::GetType(ro)");
                    CHECK(con->lpVtbl->IsConnected(con, (BOOL *)noacc) == E_POINTER, "Conn::IsConnected(noacc)");
                    g_con_qi_addr = 0;
                    hr = con->lpVtbl->ConnectTo(con, &g_fake_con);
                    CHECK(hr == (HRESULT)0x80070224u, "Conn::ConnectTo hr=0x%lx", (unsigned long)hr);
#if defined(_M_IX86) || defined(__i386__)
                    CHECK(g_con_qi_addr != 0 && g_con_qi_addr < 0x80000000u, "ConnectTo i386 riid=0x%lx", (unsigned long)g_con_qi_addr);
#endif
                    MyPart *part = NULL;
                    CHECK(con->lpVtbl->QueryInterface(con, &IID_IPart_, (void **)&part) == S_OK && part, "Conn::QI(IPart)");
                    if (part) {
                        CHECK(part->lpVtbl->GetName(part, (LPWSTR *)ro) == E_POINTER, "Part::GetName(ro)");
                        CHECK(part->lpVtbl->GetSubType(part, (GUID *)noacc) == E_POINTER, "Part::GetSubType(noacc)");
                        LPWSTR pname = NULL;
                        CHECK(part->lpVtbl->GetName(part, &pname) == S_OK && pname, "Part::GetName valid");
                        if (pname) CoTaskMemFree(pname);
                        part->lpVtbl->Release(part);
                    }
                    con->lpVtbl->Release(con);
                }
                topo->lpVtbl->Release(topo);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceCollection_Release(coll);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ==================================================================
 * 2. H45-MA-01: dsound_fx.cpp app_dmo_create <2 GiB pbFormat & StackGuid
 * ================================================================== */
DEFINE_GUID(CLSID_TestAppDMO_H45, 0x7a450111, 0x1440, 0x4501, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02);

typedef struct TestAppDmo {
    IMediaObject mo;
    IMediaObjectInPlace ip;
    volatile LONG refs;
    int set_in_calls, set_out_calls;
    uintptr_t in_mt_addr, in_fmt_addr, out_mt_addr, out_fmt_addr, qi_ip_addr;
    WORD in_tag, in_ch, in_bits;
    DWORD in_rate;
    int raise_in_set_input;
} TestAppDmo;

static TestAppDmo g_dmo;
static uintptr_t g_cf_riid_addr = 0;
static int g_cf_calls = 0;

static HRESULT WINAPI dmo_qi(IMediaObject *iface, REFIID riid, void **out)
{
    TestAppDmo *d = (TestAppDmo *)iface;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaObject)) {
        InterlockedIncrement(&d->refs);
        *out = &d->mo;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMediaObjectInPlace)) {
        d->qi_ip_addr = (uintptr_t)riid;
        InterlockedIncrement(&d->refs);
        *out = &d->ip;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(IMediaObject *iface) { return (ULONG)InterlockedIncrement(&((TestAppDmo *)iface)->refs); }
static ULONG WINAPI dmo_release(IMediaObject *iface) { return (ULONG)InterlockedDecrement(&((TestAppDmo *)iface)->refs); }
static HRESULT WINAPI dmo_get_stream_count(IMediaObject *s, DWORD *i, DWORD *o) { (void)s; *i = 1; *o = 1; return S_OK; }
static HRESULT WINAPI dmo_notimpl_u(IMediaObject *s, DWORD i, DWORD *p) { (void)s; (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dmo_notimpl_mt(IMediaObject *s, DWORD i, DWORD t, DMO_MEDIA_TYPE *m) { (void)s; (void)i; (void)t; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dmo_set_in(IMediaObject *iface, DWORD idx, const DMO_MEDIA_TYPE *pmt, DWORD flags)
{
    TestAppDmo *d = (TestAppDmo *)iface;
    (void)idx; (void)flags;
    d->set_in_calls++;
    d->in_mt_addr = (uintptr_t)pmt;
    d->in_fmt_addr = pmt ? (uintptr_t)pmt->pbFormat : 0;
    if (pmt && pmt->pbFormat && pmt->cbFormat >= sizeof(WAVEFORMATEX)) {
        const WAVEFORMATEX *wf = (const WAVEFORMATEX *)pmt->pbFormat;
        d->in_tag = wf->wFormatTag;
        d->in_ch = wf->nChannels;
        d->in_rate = wf->nSamplesPerSec;
        d->in_bits = wf->wBitsPerSample;
    }
    if (d->raise_in_set_input) {
        d->raise_in_set_input = 0;
        RaiseException(EXC_H45_FX, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI dmo_set_out(IMediaObject *iface, DWORD idx, const DMO_MEDIA_TYPE *pmt, DWORD flags)
{
    TestAppDmo *d = (TestAppDmo *)iface;
    (void)idx; (void)flags;
    d->set_out_calls++;
    d->out_mt_addr = (uintptr_t)pmt;
    d->out_fmt_addr = pmt ? (uintptr_t)pmt->pbFormat : 0;
    return S_OK;
}
static HRESULT WINAPI dmo_get_cur(IMediaObject *s, DWORD i, DMO_MEDIA_TYPE *m) { (void)s; (void)i; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dmo_get_sz(IMediaObject *s, DWORD i, DWORD *a, DWORD *b, DWORD *c) { (void)s; (void)i; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI dmo_get_lat(IMediaObject *s, DWORD i, REFERENCE_TIME *r) { (void)s; (void)i; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI dmo_get_os(IMediaObject *s, DWORD i, DWORD *a, DWORD *b) { (void)s; (void)i; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI dmo_noop(IMediaObject *s) { (void)s; return S_OK; }
static HRESULT WINAPI dmo_disc(IMediaObject *s, DWORD i) { (void)s; (void)i; return S_OK; }
static HRESULT WINAPI dmo_pi(IMediaObject *s, DWORD i, IMediaBuffer *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME l) { (void)s; (void)i; (void)b; (void)f; (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dmo_po(IMediaObject *s, DWORD f, DWORD c, DMO_OUTPUT_DATA_BUFFER *b, DWORD *st) { (void)s; (void)f; (void)c; (void)b; (void)st; return S_OK; }
static HRESULT WINAPI dmo_lock(IMediaObject *s, LONG b) { (void)s; (void)b; return S_OK; }

static HRESULT WINAPI dmo_set_lat(IMediaObject *s, DWORD i, REFERENCE_TIME r) { (void)s; (void)i; (void)r; return E_NOTIMPL; }
static IMediaObjectVtbl g_dmo_mo_vtbl = {
    .QueryInterface = dmo_qi,
    .AddRef = dmo_addref,
    .Release = dmo_release,
    .GetStreamCount = dmo_get_stream_count,
    .GetInputStreamInfo = dmo_notimpl_u,
    .GetOutputStreamInfo = dmo_notimpl_u,
    .GetInputType = dmo_notimpl_mt,
    .GetOutputType = dmo_notimpl_mt,
    .SetInputType = dmo_set_in,
    .SetOutputType = dmo_set_out,
    .GetInputCurrentType = dmo_get_cur,
    .GetOutputCurrentType = dmo_get_cur,
    .GetInputSizeInfo = dmo_get_sz,
    .GetOutputSizeInfo = dmo_get_os,
    .GetInputMaxLatency = dmo_get_lat,
    .SetInputMaxLatency = dmo_set_lat,
    .Flush = dmo_noop,
    .Discontinuity = dmo_disc,
    .AllocateStreamingResources = dmo_noop,
    .FreeStreamingResources = dmo_noop,
    .GetInputStatus = dmo_notimpl_u,
    .ProcessInput = dmo_pi,
    .ProcessOutput = dmo_po,
    .Lock = dmo_lock,
};

static TestAppDmo *dmo_from_ip(IMediaObjectInPlace *iface)
{
    return (TestAppDmo *)((char *)iface - offsetof(TestAppDmo, ip));
}
static HRESULT WINAPI dmo_ip_qi(IMediaObjectInPlace *s, REFIID r, void **o) { return dmo_qi(&dmo_from_ip(s)->mo, r, o); }
static ULONG WINAPI dmo_ip_addref(IMediaObjectInPlace *s) { return dmo_addref(&dmo_from_ip(s)->mo); }
static ULONG WINAPI dmo_ip_release(IMediaObjectInPlace *s) { return dmo_release(&dmo_from_ip(s)->mo); }
static HRESULT WINAPI dmo_ip_process(IMediaObjectInPlace *s, ULONG sz, BYTE *data, REFERENCE_TIME t, DWORD fl) { (void)s; (void)sz; (void)data; (void)t; (void)fl; return S_OK; }
static HRESULT WINAPI dmo_ip_clone(IMediaObjectInPlace *s, IMediaObjectInPlace **o) { (void)s; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI dmo_ip_lat(IMediaObjectInPlace *s, REFERENCE_TIME *l) { (void)s; *l = 0; return S_OK; }

static IMediaObjectInPlaceVtbl g_dmo_ip_vtbl = {
    dmo_ip_qi, dmo_ip_addref, dmo_ip_release,
    dmo_ip_process, dmo_ip_clone, dmo_ip_lat
};

typedef struct TestDmoCF { IClassFactory cf; } TestDmoCF;
static HRESULT WINAPI cf_qi(IClassFactory *s, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_ref(IClassFactory *s) { (void)s; return 2; }
static HRESULT WINAPI cf_create(IClassFactory *s, IUnknown *outer, REFIID riid, void **out)
{
    (void)s;
    g_cf_calls++;
    g_cf_riid_addr = (uintptr_t)riid;
    if (outer) return CLASS_E_NOAGGREGATION;
    return dmo_qi(&g_dmo.mo, riid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };
static TestDmoCF g_cf = { { &g_cf_vtbl } };

struct dsound_setfx_arg {
    IDirectSoundBuffer8 *b8;
    DSEFFECTDESC desc;
    DWORD res;
    HRESULT hr;
};
static void call_dsound_setfx(void *arg)
{
    struct dsound_setfx_arg *a = (struct dsound_setfx_arg *)arg;
    a->hr = IDirectSoundBuffer8_SetFX(a->b8, 1, &a->desc, &a->res);
}

static void test_dsound_app_dmo_p0(void)
{
    memset(&g_dmo, 0, sizeof(g_dmo));
    g_dmo.mo.lpVtbl = &g_dmo_mo_vtbl;
    g_dmo.ip.lpVtbl = &g_dmo_ip_vtbl;
    g_dmo.refs = 1;
    g_cf_calls = 0;
    g_cf_riid_addr = 0;

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestAppDMO_H45, (IUnknown *)&g_cf.cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK) return;

    IDirectSound8 *ds = NULL;
    hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%lx", (unsigned long)hr);
    if (ds) {
        hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
        CHECK(hr == DS_OK, "SetCooperativeLevel hr=0x%lx", (unsigned long)hr);

        WAVEFORMATEX wf = { 0 };
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 48000 * 4;

        DSBUFFERDESC bd = { 0 };
        bd.dwSize = sizeof(bd);
        bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        bd.dwBufferBytes = 48000 * 4 / 2;
        bd.lpwfxFormat = &wf;

        IDirectSoundBuffer *b = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &b, NULL);
        CHECK(hr == DS_OK && b != NULL, "CreateSoundBuffer(CTRLFX) hr=0x%lx", (unsigned long)hr);
        if (b) {
            IDirectSoundBuffer8 *b8 = NULL;
            hr = IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
            CHECK(hr == DS_OK && b8 != NULL, "QI(IDirectSoundBuffer8) hr=0x%lx", (unsigned long)hr);
            if (b8) {
                DSEFFECTDESC ed = { 0 };
                ed.dwSize = sizeof(ed);
                ed.guidDSFXClass = CLSID_TestAppDMO_H45;
                DWORD res = 0;
                hr = IDirectSoundBuffer8_SetFX(b8, 1, &ed, &res);
                CHECK(hr == DS_OK && res == DSFXR_LOCSOFTWARE, "SetFX(app DMO) hr=0x%lx res=%lu", (unsigned long)hr, (unsigned long)res);
                CHECK(g_cf_calls == 1 && g_dmo.set_in_calls == 1 && g_dmo.set_out_calls == 1,
                      "app DMO calls cf=%d in=%d out=%d", g_cf_calls, g_dmo.set_in_calls, g_dmo.set_out_calls);
                CHECK(g_dmo.in_tag == WAVE_FORMAT_PCM && g_dmo.in_ch == 2 && g_dmo.in_rate == 48000 && g_dmo.in_bits == 16,
                      "app DMO staged WAVEFORMATEX tag=%u ch=%u rate=%lu bits=%u",
                      g_dmo.in_tag, g_dmo.in_ch, (unsigned long)g_dmo.in_rate, g_dmo.in_bits);
                CHECK(g_dmo.in_fmt_addr != 0 && g_dmo.out_fmt_addr == g_dmo.in_fmt_addr,
                      "app DMO staged pbFormat non-null");
#if defined(_M_IX86) || defined(__i386__)
                CHECK(g_cf_riid_addr != 0 && g_cf_riid_addr < 0x80000000u,
                      "app DMO i386 CoCreateInstance riid=0x%lx >= 2 GiB", (unsigned long)g_cf_riid_addr);
                CHECK(g_dmo.in_mt_addr != 0 && g_dmo.in_mt_addr < 0x80000000u,
                      "app DMO i386 SetInputType mt=0x%lx >= 2 GiB", (unsigned long)g_dmo.in_mt_addr);
                CHECK(g_dmo.in_fmt_addr != 0 && g_dmo.in_fmt_addr < 0x80000000u,
                      "app DMO i386 SetInputType pbFormat=0x%lx >= 2 GiB", (unsigned long)g_dmo.in_fmt_addr);
                CHECK(g_dmo.out_fmt_addr != 0 && g_dmo.out_fmt_addr < 0x80000000u,
                      "app DMO i386 SetOutputType pbFormat=0x%lx >= 2 GiB", (unsigned long)g_dmo.out_fmt_addr);
                CHECK(g_dmo.qi_ip_addr != 0 && g_dmo.qi_ip_addr < 0x80000000u,
                      "app DMO i386 QI(IMediaObjectInPlace) riid=0x%lx >= 2 GiB", (unsigned long)g_dmo.qi_ip_addr);
#endif
                /* Clear effects -> refs return cleanly to 1 */
                CHECK(IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL) == DS_OK, "SetFX(0) clear");
                CHECK(g_dmo.refs == 1, "app DMO refs after clear=%ld (want 1)", (long)g_dmo.refs);

                /* SEH unwind inside SetInputType must free staged fmt_buf and release mo */
                g_dmo.raise_in_set_input = 1;
                struct dsound_setfx_arg sa = { b8, ed, 0, S_OK };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(call_dsound_setfx, &sa, &sn);
                CHECK(caught == 1 && sn.code == EXC_H45_FX, "app DMO SEH unwind caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(g_dmo.refs == 1, "app DMO refs after SetInputType SEH=%ld (want 1)", (long)g_dmo.refs);

                IDirectSoundBuffer8_Release(b8);
            }
            IDirectSoundBuffer_Release(b);
        }
        IDirectSound8_Release(ds);
    }
    CoRevokeClassObject(cookie);
}

/* ==================================================================
 * 3. H45-MA-06: XAudio2 FxHold nested SEH unwind & try_vec_grow
 * ================================================================== */
typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct MockXapo {
    IXAPO xapo;
    IXAPOParameters params;
    volatile LONG refs;
    volatile LONG param_refs;
    volatile LONG lock_calls;
    volatile LONG unlock_calls;
    int has_params;
    int raise_on_unlock;
    int raise_on_release;
    int raise_on_param_release;
} MockXapo;

static MockXapo *xapo_from_params(IXAPOParameters *p)
{
    return (MockXapo *)((char *)p - offsetof(MockXapo, params));
}

static HRESULT WINAPI mx_qi(IXAPO *s, REFIID riid, void **out)
{
    MockXapo *m = (MockXapo *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IXAPO)) {
        InterlockedIncrement(&m->refs);
        *out = &m->xapo;
        return S_OK;
    }
    if (m->has_params && IsEqualGUID(riid, &IID_IXAPOParameters)) {
        InterlockedIncrement(&m->param_refs);
        *out = &m->params;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mx_addref(IXAPO *s) { return (ULONG)InterlockedIncrement(&((MockXapo *)s)->refs); }
static ULONG WINAPI mx_release(IXAPO *s)
{
    MockXapo *m = (MockXapo *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_release) {
        m->raise_on_release = 0;
        RaiseException(EXC_H45_FX, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mx_get_reg(IXAPO *s, XAPO_REGISTRATION_PROPERTIES **pp)
{
    (void)s;
    XAPO_REGISTRATION_PROPERTIES *rp = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(*rp));
    if (!rp) return E_OUTOFMEMORY;
    memset(rp, 0, sizeof(*rp));
    rp->Flags = XAPO_FLAG_INPLACE_SUPPORTED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    rp->MinInputBufferCount = 1; rp->MaxInputBufferCount = 1;
    rp->MinOutputBufferCount = 1; rp->MaxOutputBufferCount = 1;
    *pp = rp;
    return S_OK;
}
static HRESULT WINAPI mx_is_in(IXAPO *s, const WAVEFORMATEX *o, const WAVEFORMATEX *i, WAVEFORMATEX **n) { (void)s; (void)o; (void)i; (void)n; return S_OK; }
static HRESULT WINAPI mx_is_out(IXAPO *s, const WAVEFORMATEX *i, const WAVEFORMATEX *o, WAVEFORMATEX **n) { (void)s; (void)i; (void)o; (void)n; return S_OK; }
static HRESULT WINAPI mx_init(IXAPO *s, const void *d, UINT32 b) { (void)s; (void)d; (void)b; return S_OK; }
static void WINAPI mx_reset(IXAPO *s) { (void)s; }
static HRESULT WINAPI mx_lock(IXAPO *s, UINT32 ic, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *ip,
                              UINT32 oc, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *op)
{
    (void)ic; (void)ip; (void)oc; (void)op;
    InterlockedIncrement(&((MockXapo *)s)->lock_calls);
    return S_OK;
}
static void WINAPI mx_unlock(IXAPO *s)
{
    MockXapo *m = (MockXapo *)s;
    InterlockedIncrement(&m->unlock_calls);
    if (m->raise_on_unlock) {
        m->raise_on_unlock = 0;
        RaiseException(EXC_H45_FX, 0, 0, NULL);
    }
}
static void WINAPI mx_process(IXAPO *s, UINT32 ic, const XAPO_PROCESS_BUFFER_PARAMETERS *ip,
                              UINT32 oc, XAPO_PROCESS_BUFFER_PARAMETERS *op, BOOL en)
{
    (void)s; (void)ic; (void)ip; (void)oc; (void)op; (void)en;
}
static UINT32 WINAPI mx_calc_in(IXAPO *s, UINT32 o) { (void)s; return o; }
static UINT32 WINAPI mx_calc_out(IXAPO *s, UINT32 i) { (void)s; return i; }

static IXAPOVtbl g_mx_vtbl = {
    mx_qi, mx_addref, mx_release,
    mx_get_reg, mx_is_in, mx_is_out, mx_init, mx_reset,
    mx_lock, mx_unlock, mx_process, mx_calc_in, mx_calc_out
};

static HRESULT WINAPI mp_qi(IXAPOParameters *p, REFIID r, void **o) { return mx_qi(&xapo_from_params(p)->xapo, r, o); }
static ULONG WINAPI mp_addref(IXAPOParameters *p) { return (ULONG)InterlockedIncrement(&xapo_from_params(p)->param_refs); }
static ULONG WINAPI mp_release(IXAPOParameters *p)
{
    MockXapo *m = xapo_from_params(p);
    LONG r = InterlockedDecrement(&m->param_refs);
    if (m->raise_on_param_release) {
        m->raise_on_param_release = 0;
        RaiseException(EXC_H45_FX, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void WINAPI mp_set(IXAPOParameters *p, const void *d, UINT32 sz) { (void)p; (void)d; (void)sz; }
static void WINAPI mp_get(IXAPOParameters *p, void *d, UINT32 sz) { (void)p; (void)d; (void)sz; }

static IXAPOParametersVtbl g_mp_vtbl = {
    mp_qi, mp_addref, mp_release, mp_set, mp_get
};

static void mx_init_obj(MockXapo *m, int has_params)
{
    memset(m, 0, sizeof(*m));
    m->xapo.lpVtbl = &g_mx_vtbl;
    m->params.lpVtbl = &g_mp_vtbl;
    m->refs = 1;
    m->param_refs = 1;
    m->has_params = has_params;
}

struct xa2_clear_arg {
    IXAudio2SourceVoice *src;
    HRESULT hr;
};
static void call_xa2_clear_chain(void *arg)
{
    struct xa2_clear_arg *a = (struct xa2_clear_arg *)arg;
    a->hr = IXAudio2SourceVoice_SetEffectChain(a->src, NULL);
}

static void test_xaudio2_p0(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!mod) return;
    xa2_create_t create_fn = (xa2_create_t)GetProcAddress(mod, "XAudio2Create");
    CHECK(create_fn != NULL, "GetProcAddress(XAudio2Create)");
    if (!create_fn) { FreeLibrary(mod); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = create_fn(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%lx", (unsigned long)hr);
    if (!xa) { FreeLibrary(mod); return; }

    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=0x%lx", (unsigned long)hr);
    if (!master) { IXAudio2_Release(xa); FreeLibrary(mod); return; }

    WAVEFORMATEX wf = { 0 };
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    IXAudio2SourceVoice *src = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &src, &wf, 0, 2.0f, NULL, NULL, NULL);
    CHECK(hr == S_OK && src != NULL, "CreateSourceVoice hr=0x%lx", (unsigned long)hr);
    if (src) {
        /* 3a. Nested SEH unwind inside FxHold::drop across 3 effects (with IXAPOParameters):
         *     ~FxHold -> release_fx_list -> fx[0].Unlock raises SEH #1 -> FxHold::drop re-arms &
         *     drains back-to-front: fx[2].Unlock raises nested SEH #2 -> re-enters FxHold::drop ->
         *     fx[2].Release -> fx[1].Unlock -> fx[1].params.Release raises nested SEH #3 ->
         *     re-enters FxHold::drop -> fx[1].Release -> fx[0].Release -> delete box.
         *     Every effect must end with unlock_calls == 1, refs == 1, param_refs == 1 (0 leaks, 0 doubles). */
        MockXapo fx[3];
        mx_init_obj(&fx[0], 0);
        mx_init_obj(&fx[1], 1);
        mx_init_obj(&fx[2], 1);

        XAUDIO2_EFFECT_DESCRIPTOR desc[3];
        for (int i = 0; i < 3; i++) {
            desc[i].pEffect = (IUnknown *)&fx[i].xapo;
            desc[i].InitialState = TRUE;
            desc[i].OutputChannels = 2;
        }
        XAUDIO2_EFFECT_CHAIN chain = { 3, desc };
        hr = IXAudio2SourceVoice_SetEffectChain(src, &chain);
        CHECK(hr == S_OK, "SetEffectChain(3) hr=0x%lx", (unsigned long)hr);
        CHECK(fx[0].lock_calls == 1 && fx[1].lock_calls == 1 && fx[2].lock_calls == 1,
              "all 3 XAPOs locked (%ld,%ld,%ld)", (long)fx[0].lock_calls, (long)fx[1].lock_calls, (long)fx[2].lock_calls);
        CHECK(fx[0].refs == 2 && fx[1].refs == 2 && fx[2].refs == 2,
              "all 3 XAPOs ref==2 (%ld,%ld,%ld)", (long)fx[0].refs, (long)fx[1].refs, (long)fx[2].refs);
        CHECK(fx[1].param_refs == 2 && fx[2].param_refs == 2,
              "params ref==2 (%ld,%ld)", (long)fx[1].param_refs, (long)fx[2].param_refs);

        /* Arm multi-level nested SEH during SetEffectChain(NULL) */
        fx[0].raise_on_unlock = 1;
        fx[2].raise_on_unlock = 1;
        fx[1].raise_on_param_release = 1;
        fx[1].raise_on_release = 1;

        struct xa2_clear_arg ca = { src, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_xa2_clear_chain, &ca, &sn);
        CHECK(caught == 1 && sn.code == EXC_H45_FX && sn.asked >= 4,
              "nested FxHold SEH caught=%d code=0x%lx asked=%ld", caught, (unsigned long)sn.code, (long)sn.asked);
        for (int i = 0; i < 3; i++) {
            CHECK(fx[i].unlock_calls == 1, "fx[%d] unlock_calls=%ld (want 1)", i, (long)fx[i].unlock_calls);
            CHECK(fx[i].refs == 1, "fx[%d] refs=%ld (want 1, no leak/double-release)", i, (long)fx[i].refs);
            CHECK(fx[i].param_refs == 1, "fx[%d] param_refs=%ld (want 1)", i, (long)fx[i].param_refs);
        }

        /* 3b. build_and_lock_fx huge invalid EffectCount + multi-effect growth (32 effects) */
        XAUDIO2_EFFECT_CHAIN bad_chain = { 0x40000000u, desc };
        hr = IXAudio2SourceVoice_SetEffectChain(src, &bad_chain);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetEffectChain(huge EffectCount) hr=0x%lx", (unsigned long)hr);

        MockXapo many[32];
        XAUDIO2_EFFECT_DESCRIPTOR mdesc[32];
        for (int i = 0; i < 32; i++) {
            mx_init_obj(&many[i], 0);
            mdesc[i].pEffect = (IUnknown *)&many[i].xapo;
            mdesc[i].InitialState = TRUE;
            mdesc[i].OutputChannels = 2;
        }
        XAUDIO2_EFFECT_CHAIN mchain = { 32, mdesc };
        hr = IXAudio2SourceVoice_SetEffectChain(src, &mchain);
        CHECK(hr == S_OK, "SetEffectChain(32) hr=0x%lx", (unsigned long)hr);
        hr = IXAudio2SourceVoice_SetEffectChain(src, NULL);
        CHECK(hr == S_OK, "SetEffectChain(NULL) after 32 hr=0x%lx", (unsigned long)hr);
        for (int i = 0; i < 32; i++) {
            CHECK(many[i].lock_calls == 1 && many[i].unlock_calls == 1 && many[i].refs == 1,
                  "many[%d] lock=%ld unlock=%ld refs=%ld", i,
                  (long)many[i].lock_calls, (long)many[i].unlock_calls, (long)many[i].refs);
        }

        IXAudio2SourceVoice_DestroyVoice(src);
    }
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD old = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    CHECK(ro != NULL && noacc != NULL, "VirtualAlloc ro/noacc");

    if (ro && noacc) test_audio_p0(ro, noacc);
    test_dsound_app_dmo_p0();
    test_xaudio2_p0();

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H45_P0_AUD_XA2_FX_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H45_P0_AUD_XA2_FX_1440 OK (%d checks)\n", g_checks);
    return 0;
}
