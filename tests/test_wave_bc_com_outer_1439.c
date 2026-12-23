/*
 * Wave BC 1439 regression tests (dual-arch x86_64 & i386):
 *   1. Guest-outer COM aggregation & delegation hardening across all 12 sibling files:
 *      - CoCreateFreeThreadedMarshaler (Ftm/FtmInner/FtmMarshal/FtmAgile)
 *      - CLSID_FilterGraphNoThread FTM tear-off (tt_com_qi_ftm / FtmTearOff w/ guest controlling_unknown)
 *      - CreateStdDispatch (StdDispatch via tt::AggCom + non-aggregated IUnknown identity)
 *      - DirectSound FX / DMO (GUID_DSFX_STANDARD_GARGLE & I3DL2REVERB + IMediaObject tear-off)
 *      - HlinkCreateExtensionServices (ExtensionServicesObj + IAuthenticate tear-off)
 *      - DirectShow BaseFilter (CLSID_NullRenderer)
 *      - p2/p4 satellites: CLSID_ITSProtocol (itss.dll), CLSID_MimeHtmlProtocol (inetcomm.dll),
 *        CLSID_StillImage (sti.dll)
 *      - Ole32PSFactoryBuffer / Ole32ProxyBuffer (CLSID_PSFactoryBuffer CreateProxy)
 *      - CoGetStdMarshalEx (AggStdMarshalInner / AggStdMarshalTearOff)
 *      - AviFileImpl (CLSID_AVIFile via avifil32.dll)
 *      - amdxc64!AmdExtD3DCreateInterface (x86_64 only: IAmdExtAntiLagApi & IAmdExtFfxApi)
 *      Each exercises: normal outer delegation, corrupt/NULL/unmapped outer vtable (E_FAIL / 0,
 *      no crash), and guest SEH RaiseException + guest AV unwinds inside outer QI/AddRef/Release
 *      under tt::AppCall (caught by guest VEH, never escalated to tt_host_fault_fatal).
 *   2. NULL-REFIID QueryInterface / factory guards (E_POINTER + *ppv == NULL, no crash):
 *      - propsys (MemStoreFactory, PropSystemFactory, PropertyDescriptionListImpl)
 *      - coremessaging (DispatcherQueueControllerImpl, DispatcherQueueImpl, DispatcherQueueTimerImpl,
 *        ShutdownAsyncAction, DispatcherQueueFactory)
 *      - ddraw (DDImpl<B>::QueryInterface)
 *      - marshal (Ole32PSFactoryBuffer::CreateProxy / CreateStub, Ole32ProxyBuffer::QueryInterface)
 *      - quartz / dshow / qedit (Graph::inner_qi, BaseFilter::inner_qi, SystemClock, MemoryAllocator,
 *        SampleGrabber)
 *      - evr / mfformat (EvrVideoMixer::inner_qi, EvrVideoPresenter::inner_qi)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* GUIDs for tested classes & interfaces */
static const IID kIID_CustomOuter =
    { 0x1439bc01, 0xbbbb, 0x4ccc, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
static const IID kIID_IAgileObject =
    { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90 } };
static const IID kIID_IPSFactoryBuffer =
    { 0xd5f569d0, 0x593b, 0x101a, { 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a } };
static const CLSID kCLSID_PSFactoryBuffer =
    { 0x00000320, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const CLSID kCLSID_DSFX_Gargle =
    { 0xdafd8210, 0x5711, 0x4b91, { 0x9f, 0xe3, 0xf7, 0x5b, 0x7a, 0xe2, 0x79, 0xbf } };
static const CLSID kCLSID_DSFX_I3DL2Reverb =
    { 0xef985e71, 0xd5c7, 0x42d4, { 0xba, 0x4d, 0x2d, 0x07, 0x3e, 0x2e, 0x96, 0xf4 } };
static const IID kIID_IDirectSoundFXGargle =
    { 0xd616f352, 0xd622, 0x11ce, { 0xaa, 0xc5, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3 } };
static const IID kIID_IDirectSoundFXI3DL2Reverb =
    { 0x4b166a6a, 0x0d66, 0x43f3, { 0x80, 0xe3, 0xee, 0x62, 0x80, 0xde, 0xe1, 0xa4 } };
static const IID kIID_IMediaObject =
    { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const IID kIID_IExtensionServices =
    { 0x79eac9cb, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const IID kIID_IAuthenticate =
    { 0x79eac9d0, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const CLSID kCLSID_NullRenderer =
    { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const CLSID kCLSID_SampleGrabber =
    { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const CLSID kCLSID_FilterGraphNoThread =
    { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const CLSID kCLSID_SystemClock =
    { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const CLSID kCLSID_MemoryAllocator =
    { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const IID kIID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID kIID_IMediaSeeking =
    { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const IID kIID_IFilterGraph =
    { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const CLSID kCLSID_ITSProtocol =
    { 0x9d148291, 0xb9c8, 0x11d0, { 0xa4, 0xcc, 0x00, 0x00, 0xf8, 0x01, 0x49, 0xf6 } };
static const CLSID kCLSID_MimeHtmlProtocol =
    { 0x05300401, 0xbcbc, 0x11d0, { 0x85, 0xe3, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const IID kIID_IInternetProtocol =
    { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const IID kIID_IInternetProtocolInfo =
    { 0x79eac9ec, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const CLSID kCLSID_StillImage =
    { 0xb323f8e0, 0x2e68, 0x11d0, { 0x90, 0xea, 0x00, 0xaa, 0x00, 0x60, 0xf8, 0x6c } };
static const IID kIID_IStillImageW =
    { 0x641bd880, 0x2dc8, 0x11d0, { 0x90, 0xea, 0x00, 0xaa, 0x00, 0x60, 0xf8, 0x6c } };
static const CLSID kCLSID_AVIFile =
    { 0x00020000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID kIID_IAVIFile =
    { 0x00020020, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const CLSID kCLSID_InMemoryPropertyStore =
    { 0x9a02e012, 0x6303, 0x4e1e, { 0xb9, 0xa1, 0x63, 0x0f, 0x80, 0x25, 0x92, 0xc5 } };
static const CLSID kCLSID_PropertySystem =
    { 0xb8967f85, 0x58ae, 0x4f46, { 0x9f, 0xb2, 0x5d, 0x79, 0x04, 0x79, 0x8f, 0x4b } };
static const IID kIID_IPropertyDescriptionList =
    { 0x1f9fc1d0, 0xc39b, 0x4b26, { 0x81, 0x7f, 0x01, 0x19, 0x67, 0xd3, 0x44, 0x0e } };
static const IID kIID_IDirectDraw =
    { 0x6c14db80, 0xa733, 0x11ce, { 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60 } };
static const IID kIID_IDirect3DDevice9 =
    { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const IID kIID_IMFVideoPresenter =
    { 0x29aff080, 0x182a, 0x4a5d, { 0xaf, 0x3b, 0x44, 0x8f, 0x3a, 0x63, 0x46, 0xcb } };
#ifdef __x86_64__
static const IID kIID_IAmdExtFfxApi =
    { 0xb58d6601, 0x7401, 0x4234, { 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c } };
static const IID kIID_IAmdExtAntiLagApi =
    { 0x44085fbe, 0xe839, 0x40c5, { 0xbf, 0x38, 0x0e, 0xbc, 0x5a, 0xb4, 0xd0, 0xa6 } };
#endif

#define EXC_OUTER_BC 0xE000BC39u

static jmp_buf g_veh_jb;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_tid = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK bc_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXC_OUTER_BC || c == EXCEPTION_ACCESS_VIOLATION) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct GuestOuter {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG qi_calls;
    LONG addref_calls;
    LONG release_calls;
    int qi_fault;      /* 0=normal, 1=RaiseException, 2=AV */
    int addref_fault;  /* 0=normal, 1=RaiseException, 2=AV */
    int release_fault; /* 0=normal, 1=RaiseException, 2=AV */
} GuestOuter;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *self, REFIID riid, void **ppv)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->qi_calls);
    if (o->qi_fault == 1) RaiseException(EXC_OUTER_BC, 0, 0, NULL);
    if (o->qi_fault == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 1;
    }
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!riid) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_CustomOuter)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *self)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->addref_calls);
    if (o->addref_fault == 1) RaiseException(EXC_OUTER_BC, 0, 0, NULL);
    if (o->addref_fault == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 2;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG STDMETHODCALLTYPE outer_release(IUnknown *self)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->release_calls);
    if (o->release_fault == 1) RaiseException(EXC_OUTER_BC, 0, 0, NULL);
    if (o->release_fault == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 3;
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}

static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_addref, outer_release };
static const IUnknownVtbl g_null_slots = { NULL, NULL, NULL };

static void outer_init(GuestOuter *o)
{
    memset(o, 0, sizeof *o);
    o->lpVtbl = &g_outer_vtbl;
    o->refs = 1;
}

/* Exercises delegation, corrupt outer vtables, and guest SEH+AV unwinds on a delegating interface `iface`. */
static void exercise_delegating_iface(const char *tag, GuestOuter *outer, IUnknown *volatile iface,
                                      IUnknown *volatile inner_for_qi, const IID *inner_qi_iid)
{
    /* 1. Normal delegation */
    void *got = NULL;
    LONG q0 = outer->qi_calls, a0 = outer->addref_calls, r0 = outer->release_calls;
    HRESULT hr = IUnknown_QueryInterface(iface, &kIID_CustomOuter, &got);
    CHECK(hr == S_OK && got == (void *)outer && outer->qi_calls == q0 + 1,
          "%s: QI(CustomOuter) hr=%#lx got=%p qi=%ld", tag, (unsigned long)hr, got, outer->qi_calls);
    if (got) IUnknown_Release((IUnknown *)got);

    ULONG ar = IUnknown_AddRef(iface);
    ULONG rl = IUnknown_Release(iface);
    CHECK(outer->addref_calls >= a0 + 1 && outer->release_calls >= r0 + 1 && ar == rl + 1,
          "%s: AddRef/Release delegated ar=%lu rl=%lu", tag, (unsigned long)ar, (unsigned long)rl);

    /* 2. SEH RaiseException + guest AV unwind inside outer QI / AddRef / Release under tt::AppCall */
    for (int mode = 1; mode <= 2; mode++) {
        DWORD want = (mode == 1) ? EXC_OUTER_BC : EXCEPTION_ACCESS_VIOLATION;

        outer->qi_fault = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            void *tmp = NULL;
            g_veh_armed = 1;
            (void)IUnknown_QueryInterface(iface, &kIID_CustomOuter, &tmp);
            g_veh_armed = 0;
        }
        outer->qi_fault = 0;
        CHECK(g_veh_code == want, "%s: QI fault mode=%d got=%#lx want=%#lx",
              tag, mode, (unsigned long)g_veh_code, (unsigned long)want);

        outer->addref_fault = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            (void)IUnknown_AddRef(iface);
            g_veh_armed = 0;
        }
        outer->addref_fault = 0;
        CHECK(g_veh_code == want, "%s: AddRef fault mode=%d got=%#lx want=%#lx",
              tag, mode, (unsigned long)g_veh_code, (unsigned long)want);

        outer->release_fault = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            (void)IUnknown_Release(iface);
            g_veh_armed = 0;
        }
        outer->release_fault = 0;
        CHECK(g_veh_code == want, "%s: Release fault mode=%d got=%#lx want=%#lx",
              tag, mode, (unsigned long)g_veh_code, (unsigned long)want);
    }

    /* 3. Corrupt / NULL / unmapped outer vtables -> E_FAIL / 0 cleanly, no crash */
    const IUnknownVtbl *bad_vtbls[] = {
        NULL,
        (const IUnknownVtbl *)(uintptr_t)0x1000,
        &g_null_slots,
    };
    for (size_t i = 0; i < sizeof(bad_vtbls) / sizeof(bad_vtbls[0]); i++) {
        outer->lpVtbl = bad_vtbls[i];
        void *outp = (void *)(uintptr_t)0x5555;
        hr = IUnknown_QueryInterface(iface, &kIID_CustomOuter, &outp);
        CHECK(hr == E_FAIL && outp == NULL, "%s: bad vtbl[%u] QI hr=%#lx out=%p",
              tag, (unsigned)i, (unsigned long)hr, outp);
        CHECK(IUnknown_AddRef(iface) == 0, "%s: bad vtbl[%u] AddRef != 0", tag, (unsigned)i);
        CHECK(IUnknown_Release(iface) == 0, "%s: bad vtbl[%u] Release != 0", tag, (unsigned)i);
        if (inner_for_qi && inner_qi_iid) {
            void *p2 = (void *)(uintptr_t)0x6666;
            hr = IUnknown_QueryInterface(inner_for_qi, inner_qi_iid, &p2);
            CHECK(hr == E_FAIL && p2 == NULL, "%s: bad vtbl[%u] inner QI hr=%#lx out=%p",
                  tag, (unsigned)i, (unsigned long)hr, p2);
        }
    }
    outer->lpVtbl = &g_outer_vtbl;
}

typedef HRESULT (WINAPI *dll_gco_t)(REFCLSID, REFIID, void **);

static HRESULT create_via_dll(const char *dll, const CLSID *clsid, IUnknown *outer, const IID *iid, void **out)
{
    HMODULE hm = LoadLibraryA(dll);
    if (!hm) return HRESULT_FROM_WIN32(GetLastError());
    dll_gco_t gco = (dll_gco_t)GetProcAddress(hm, "DllGetClassObject");
    if (!gco) return E_FAIL;
    IClassFactory *cf = NULL;
    HRESULT hr = gco(clsid, &IID_IClassFactory, (void **)&cf);
    if (FAILED(hr) || !cf) return FAILED(hr) ? hr : E_FAIL;
    hr = IClassFactory_CreateInstance(cf, outer, iid, out);
    IClassFactory_Release(cf);
    return hr;
}

static void check_null_refiid_qi(const char *tag, IUnknown *obj)
{
    void *outp = (void *)(uintptr_t)0x1234;
    HRESULT hr = IUnknown_QueryInterface(obj, (REFIID)NULL, &outp);
    CHECK(hr == E_POINTER && outp == NULL, "%s: QI(NULL) hr=%#lx out=%p",
          tag, (unsigned long)hr, outp);
    outp = (void *)(uintptr_t)0x1234;
    hr = IUnknown_QueryInterface(obj, (REFIID)(uintptr_t)0x1000, &outp);
    CHECK(hr == E_POINTER && outp == NULL, "%s: QI(0x1000) hr=%#lx out=%p",
          tag, (unsigned long)hr, outp);
}

/* ---- 1. Guest-outer COM aggregation tests ---- */

static void test_ftm_and_tearoff(void)
{
    /* 1a. CoCreateFreeThreadedMarshaler */
    GuestOuter outer;
    outer_init(&outer);
    IUnknown *inner = NULL;
    HRESULT hr = CoCreateFreeThreadedMarshaler((IUnknown *)&outer, &inner);
    CHECK(hr == S_OK && inner != NULL, "CoCreateFreeThreadedMarshaler hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *m = NULL, *ag = NULL;
        hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)&m);
        CHECK(hr == S_OK && m != NULL, "FTM QI(IMarshal) hr=%#lx", (unsigned long)hr);
        if (m) {
            exercise_delegating_iface("FTM/IMarshal", &outer, m, inner, &IID_IMarshal);
            IUnknown_Release(m);
        }
        hr = IUnknown_QueryInterface(inner, &kIID_IAgileObject, (void **)&ag);
        CHECK(hr == S_OK && ag != NULL, "FTM QI(IAgileObject) hr=%#lx", (unsigned long)hr);
        if (ag) {
            exercise_delegating_iface("FTM/IAgileObject", &outer, ag, inner, &kIID_IAgileObject);
            IUnknown_Release(ag);
        }
        IUnknown_Release(inner);
    }

    /* 1b. Graph FtmTearOff via tt_com_qi_ftm(controlling_unknown()) */
    outer_init(&outer);
    IUnknown *g_inner = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraphNoThread, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                          &IID_IUnknown, (void **)&g_inner);
    CHECK(hr == S_OK && g_inner != NULL, "FilterGraphNoThread agg hr=%#lx", (unsigned long)hr);
    if (g_inner) {
        IUnknown *fm = NULL;
        hr = IUnknown_QueryInterface(g_inner, &IID_IMarshal, (void **)&fm);
        CHECK(hr == S_OK && fm != NULL, "Graph FtmTearOff QI(IMarshal) hr=%#lx", (unsigned long)hr);
        if (fm) {
            /* FtmTearOff holds its own refcount and delegates QI to outer */
            void *got = NULL;
            hr = IUnknown_QueryInterface(fm, &kIID_CustomOuter, &got);
            CHECK(hr == S_OK && got == (void *)&outer, "FtmTearOff QI(CustomOuter) hr=%#lx", (unsigned long)hr);
            if (got) IUnknown_Release((IUnknown *)got);

            outer.qi_fault = 2;
            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                void *tmp = NULL;
                g_veh_armed = 1;
                (void)IUnknown_QueryInterface(fm, &kIID_CustomOuter, &tmp);
                g_veh_armed = 0;
            }
            outer.qi_fault = 0;
            CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "FtmTearOff QI AV code=%#lx", (unsigned long)g_veh_code);

            outer.lpVtbl = NULL;
            void *outp = (void *)(uintptr_t)0x5555;
            hr = IUnknown_QueryInterface(fm, &kIID_CustomOuter, &outp);
            CHECK(hr == E_FAIL && outp == NULL, "FtmTearOff bad outer QI hr=%#lx", (unsigned long)hr);
            void *fm2 = (void *)(uintptr_t)0x6666;
            hr = IUnknown_QueryInterface(g_inner, &IID_IMarshal, &fm2);
            CHECK(hr == E_FAIL && fm2 == NULL, "tt_com_qi_ftm bad outer hr=%#lx", (unsigned long)hr);
            outer.lpVtbl = &g_outer_vtbl;

            IUnknown_Release(fm);
        }
        IUnknown_Release(g_inner);
    }
}

static void test_std_dispatch(void)
{
    static METHODDATA md = { L"Ping", NULL, 1, 0, CC_STDCALL, 0, DISPATCH_METHOD, VT_I4 };
    static INTERFACEDATA idata = { &md, 1 };
    ITypeInfo *ti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &ti);
    CHECK(hr == S_OK && ti != NULL, "CreateDispTypeInfo hr=%#lx", (unsigned long)hr);
    if (!ti) return;

    int dummy_target = 0;

    /* Non-aggregated COM identity check */
    IUnknown *u0 = NULL;
    hr = CreateStdDispatch(NULL, &dummy_target, ti, &u0);
    CHECK(hr == S_OK && u0 != NULL, "CreateStdDispatch(NULL) hr=%#lx", (unsigned long)hr);
    if (u0) {
        IUnknown *d = NULL, *u1 = NULL, *u2 = NULL;
        CHECK(IUnknown_QueryInterface(u0, &IID_IDispatch, (void **)&d) == S_OK && d != NULL, "StdDisp unagg QI(IDispatch)");
        CHECK(IUnknown_QueryInterface(u0, &IID_IUnknown, (void **)&u1) == S_OK, "StdDisp unagg u0->QI(IUnk)");
        if (d) {
            CHECK(IUnknown_QueryInterface(d, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2,
                  "StdDisp unagg COM identity u1=%p u2=%p", (void *)u1, (void *)u2);
            IUnknown_Release(d);
        }
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        IUnknown_Release(u0);
    }

    /* Aggregated with guest outer */
    GuestOuter outer;
    outer_init(&outer);
    IUnknown *inner = NULL;
    hr = CreateStdDispatch((IUnknown *)&outer, &dummy_target, ti, &inner);
    CHECK(hr == S_OK && inner != NULL, "CreateStdDispatch(outer) hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *disp = NULL;
        hr = IUnknown_QueryInterface(inner, &IID_IDispatch, (void **)&disp);
        CHECK(hr == S_OK && disp != NULL, "StdDisp agg QI(IDispatch) hr=%#lx", (unsigned long)hr);
        if (disp) {
            exercise_delegating_iface("StdDispatch", &outer, disp, inner, &IID_IDispatch);
            IUnknown_Release(disp);
        }
        IUnknown_Release(inner);
    }
    ITypeInfo_Release(ti);
}

static void test_dsound_fx(void)
{
    const CLSID *clsids[] = { &kCLSID_DSFX_Gargle, &kCLSID_DSFX_I3DL2Reverb };
    const IID *iids[] = { &kIID_IDirectSoundFXGargle, &kIID_IDirectSoundFXI3DL2Reverb };
    const char *names[] = { "DSFX_Gargle", "DSFX_I3DL2Reverb" };

    for (size_t k = 0; k < 2; k++) {
        GuestOuter outer;
        outer_init(&outer);
        IUnknown *inner = NULL;
        HRESULT hr = CoCreateInstance(clsids[k], (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                                      &IID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "%s agg CoCreateInstance hr=%#lx", names[k], (unsigned long)hr);
        if (!inner) continue;

        IUnknown *fx = NULL, *mo = NULL;
        hr = IUnknown_QueryInterface(inner, iids[k], (void **)&fx);
        CHECK(hr == S_OK && fx != NULL, "%s QI(primary) hr=%#lx", names[k], (unsigned long)hr);
        if (fx) {
            exercise_delegating_iface(names[k], &outer, fx, inner, iids[k]);
            IUnknown_Release(fx);
        }
        hr = IUnknown_QueryInterface(inner, &kIID_IMediaObject, (void **)&mo);
        CHECK(hr == S_OK && mo != NULL, "%s QI(IMediaObject) hr=%#lx", names[k], (unsigned long)hr);
        if (mo) {
            exercise_delegating_iface("DSFX/DmoObject", &outer, mo, inner, &kIID_IMediaObject);
            IUnknown_Release(mo);
        }
        IUnknown_Release(inner);
    }
}

static void test_hlink_ext_services(void)
{
    HMODULE hm = LoadLibraryA("hlink.dll");
    CHECK(hm != NULL, "LoadLibraryA(hlink.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *hl_create_t)(LPCWSTR, HWND, LPCWSTR, LPCWSTR, IUnknown *, REFIID, void **);
    hl_create_t fn = (hl_create_t)GetProcAddress(hm, "HlinkCreateExtensionServices");
    CHECK(fn != NULL, "GetProcAddress(HlinkCreateExtensionServices)");
    if (!fn) return;

    GuestOuter outer;
    outer_init(&outer);
    IUnknown *inner = NULL;
    HRESULT hr = fn(L"X-Test: 1", NULL, L"user", L"pass", (IUnknown *)&outer, &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "HlinkCreateExtensionServices agg hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *es = NULL, *auth = NULL;
        hr = IUnknown_QueryInterface(inner, &kIID_IExtensionServices, (void **)&es);
        CHECK(hr == S_OK && es != NULL, "Hlink QI(IExtensionServices) hr=%#lx", (unsigned long)hr);
        if (es) {
            exercise_delegating_iface("Hlink/IExtServ", &outer, es, inner, &kIID_IExtensionServices);
            IUnknown_Release(es);
        }
        hr = IUnknown_QueryInterface(inner, &kIID_IAuthenticate, (void **)&auth);
        CHECK(hr == S_OK && auth != NULL, "Hlink QI(IAuthenticate) hr=%#lx", (unsigned long)hr);
        if (auth) {
            exercise_delegating_iface("Hlink/IAuthenticate", &outer, auth, inner, &kIID_IAuthenticate);
            IUnknown_Release(auth);
        }
        IUnknown_Release(inner);
    }
}

static void test_dshow_base_filter(void)
{
    GuestOuter outer;
    outer_init(&outer);
    IUnknown *inner = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NullRenderer, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                                  &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "NullRenderer agg hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *bf = NULL, *ms = NULL;
        hr = IUnknown_QueryInterface(inner, &kIID_IBaseFilter, (void **)&bf);
        CHECK(hr == S_OK && bf != NULL, "NullRenderer QI(IBaseFilter) hr=%#lx", (unsigned long)hr);
        if (bf) {
            exercise_delegating_iface("DShow/BaseFilter", &outer, bf, inner, &kIID_IBaseFilter);
            IUnknown_Release(bf);
        }
        /* query_extra path (Renderer::query_extra -> IMediaSeeking) must also reject corrupt outer slot 1 */
        hr = IUnknown_QueryInterface(inner, &kIID_IMediaSeeking, (void **)&ms);
        CHECK(hr == S_OK && ms != NULL, "NullRenderer QI(IMediaSeeking) hr=%#lx", (unsigned long)hr);
        if (ms) {
            exercise_delegating_iface("DShow/BaseFilter/query_extra", &outer, ms, inner, &kIID_IMediaSeeking);
            IUnknown_Release(ms);
        }
        IUnknown_Release(inner);
    }
}

static void test_p2_p4_satellites(void)
{
    struct {
        const char *tag;
        const char *dll;
        const CLSID *clsid;
        const IID *iid1;
        const IID *iid2;
    } cases[] = {
        { "ITSProtocol",      "itss.dll",     &kCLSID_ITSProtocol,      &kIID_IInternetProtocol, &kIID_IInternetProtocolInfo },
        { "MimeHtmlProtocol", "inetcomm.dll", &kCLSID_MimeHtmlProtocol, &kIID_IInternetProtocol, &kIID_IInternetProtocolInfo },
        { "StillImage",       "sti.dll",      &kCLSID_StillImage,       &kIID_IStillImageW,      NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        GuestOuter outer;
        outer_init(&outer);
        IUnknown *inner = NULL;
        HRESULT hr = create_via_dll(cases[i].dll, cases[i].clsid, (IUnknown *)&outer, &IID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "%s agg create hr=%#lx", cases[i].tag, (unsigned long)hr);
        if (!inner) continue;
        IUnknown *p1 = NULL;
        hr = IUnknown_QueryInterface(inner, cases[i].iid1, (void **)&p1);
        CHECK(hr == S_OK && p1 != NULL, "%s QI(iid1) hr=%#lx", cases[i].tag, (unsigned long)hr);
        if (p1) {
            exercise_delegating_iface(cases[i].tag, &outer, p1, inner, cases[i].iid1);
            IUnknown_Release(p1);
        }
        if (cases[i].iid2) {
            IUnknown *p2 = NULL;
            hr = IUnknown_QueryInterface(inner, cases[i].iid2, (void **)&p2);
            CHECK(hr == S_OK && p2 != NULL, "%s QI(iid2) hr=%#lx", cases[i].tag, (unsigned long)hr);
            if (p2) {
                exercise_delegating_iface(cases[i].tag, &outer, p2, inner, cases[i].iid2);
                IUnknown_Release(p2);
            }
        }
        IUnknown_Release(inner);
    }
}

typedef struct IPSFactoryBuffer_local IPSFactoryBuffer_local;
typedef struct IPSFactoryBufferVtbl_local {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IPSFactoryBuffer_local *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IPSFactoryBuffer_local *);
    ULONG   (STDMETHODCALLTYPE *Release)(IPSFactoryBuffer_local *);
    HRESULT (STDMETHODCALLTYPE *CreateProxy)(IPSFactoryBuffer_local *, IUnknown *, REFIID, void **, void **);
    HRESULT (STDMETHODCALLTYPE *CreateStub)(IPSFactoryBuffer_local *, REFIID, IUnknown *, void **);
} IPSFactoryBufferVtbl_local;
struct IPSFactoryBuffer_local { const IPSFactoryBufferVtbl_local *lpVtbl; };

static void test_ole32_psfactory_and_combase_avifile(void)
{
    /* Ole32PSFactoryBuffer::CreateProxy & CreateStub */
    IPSFactoryBuffer_local *psf = NULL;
    HRESULT hr = CoGetClassObject(&kCLSID_PSFactoryBuffer, CLSCTX_INPROC_SERVER, NULL,
                                  &kIID_IPSFactoryBuffer, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "CoGetClassObject(PSFactoryBuffer) hr=%#lx", (unsigned long)hr);
    if (psf) {
        /* NULL REFIID on CreateProxy & CreateStub */
        void *prx = (void *)(uintptr_t)0x1234, *itf = (void *)(uintptr_t)0x5678, *stb = (void *)(uintptr_t)0x9abc;
        hr = psf->lpVtbl->CreateProxy(psf, NULL, (REFIID)NULL, &prx, &itf);
        CHECK(hr == E_POINTER && prx == NULL && itf == NULL, "PSF::CreateProxy(NULL iid) hr=%#lx", (unsigned long)hr);
        hr = psf->lpVtbl->CreateStub(psf, (REFIID)NULL, NULL, &stb);
        CHECK(hr == E_POINTER && stb == NULL, "PSF::CreateStub(NULL iid) hr=%#lx", (unsigned long)hr);

        GuestOuter outer;
        outer_init(&outer);
        /* CreateProxy with corrupt outer must return E_FAIL */
        outer.lpVtbl = NULL;
        hr = psf->lpVtbl->CreateProxy(psf, (IUnknown *)&outer, &IID_IPersist, &prx, &itf);
        CHECK(hr == E_FAIL && prx == NULL && itf == NULL, "PSF::CreateProxy(bad outer) hr=%#lx", (unsigned long)hr);
        outer.lpVtbl = &g_outer_vtbl;

        /* Valid aggregated proxy */
        IUnknown *proxy = NULL, *iface = NULL;
        hr = psf->lpVtbl->CreateProxy(psf, (IUnknown *)&outer, &IID_IPersist, (void **)&proxy, (void **)&iface);
        CHECK(hr == S_OK && proxy != NULL && iface != NULL, "PSF::CreateProxy(IPersist) hr=%#lx", (unsigned long)hr);
        if (proxy && iface) {
            check_null_refiid_qi("Ole32ProxyBuffer", proxy);
            exercise_delegating_iface("Ole32ProxyIface", &outer, iface, proxy, &IID_IPersist);
            IUnknown_Release(iface);
            IUnknown_Release(proxy);
        }
        psf->lpVtbl->Release(psf);
    }

    /* CoGetStdMarshalEx (combase.dll) */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *cgsme_t)(IUnknown *, DWORD, IUnknown **);
        cgsme_t fn = (cgsme_t)GetProcAddress(hcb, "CoGetStdMarshalEx");
        CHECK(fn != NULL, "GetProcAddress(CoGetStdMarshalEx)");
        if (fn) {
            GuestOuter outer;
            outer_init(&outer);
            IUnknown *inner = NULL;
            hr = fn((IUnknown *)&outer, 1 /* SMEXF_SERVER */, &inner);
            CHECK(hr == S_OK && inner != NULL, "CoGetStdMarshalEx hr=%#lx", (unsigned long)hr);
            if (inner) {
                IUnknown *m = NULL;
                hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)&m);
                CHECK(hr == S_OK && m != NULL, "AggStdMarshal QI(IMarshal) hr=%#lx", (unsigned long)hr);
                if (m) {
                    exercise_delegating_iface("CoGetStdMarshalEx", &outer, m, inner, &IID_IMarshal);
                    IUnknown_Release(m);
                }
                IUnknown_Release(inner);
            }
        }
        /* InternalCreateIdentityHandler, InternalCreateCAggId, InternalCAggIdSetHandler */
        typedef HRESULT (WINAPI *icih_t)(IUnknown *, DWORD, void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *iccai_t)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
        typedef HRESULT (WINAPI *icaish_t)(IUnknown *, IUnknown *);
        icih_t pCreateStdId = (icih_t)GetProcAddress(hcb, "InternalCreateIdentityHandler");
        iccai_t pCreateAggId = (iccai_t)GetProcAddress(hcb, "InternalCreateCAggId");
        icaish_t pSetHandler = (icaish_t)GetProcAddress(hcb, "InternalCAggIdSetHandler");
        CHECK(pCreateStdId != NULL && pCreateAggId != NULL && pSetHandler != NULL,
              "GetProcAddress(combase internal identity exports)");
        if (pCreateStdId) {
            GuestOuter outer;
            outer_init(&outer);
            IUnknown *inner = NULL;
            hr = pCreateStdId((IUnknown *)&outer, 0, NULL, 0, &IID_IUnknown, (void **)&inner);
            CHECK(hr == S_OK && inner != NULL, "InternalCreateIdentityHandler hr=%#lx", (unsigned long)hr);
            if (inner) {
                IUnknown *m = NULL;
                hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)&m);
                CHECK(hr == S_OK && m != NULL, "StdIdentityHandler QI(IMarshal) hr=%#lx", (unsigned long)hr);
                if (m) {
                    exercise_delegating_iface("StdIdentityMarshalTearOff", &outer, m, inner, &IID_IMarshal);
                    IUnknown_Release(m);
                }
                IUnknown_Release(inner);
            }
        }
        if (pCreateAggId && pSetHandler) {
            GuestOuter outer, h1, h2;
            outer_init(&outer);
            outer_init(&h1);
            outer_init(&h2);
            IUnknown *inner = NULL;
            hr = pCreateAggId(&kCLSID_SystemClock, 0, (IUnknown *)&outer, &IID_IUnknown, (void **)&inner);
            CHECK(hr == S_OK && inner != NULL, "InternalCreateCAggId hr=%#lx", (unsigned long)hr);
            if (inner) {
                IUnknown *m = NULL;
                hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)&m);
                CHECK(hr == S_OK && m != NULL, "AggIdHandler QI(IMarshal) hr=%#lx", (unsigned long)hr);
                if (m) {
                    exercise_delegating_iface("AggIdMarshalTearOff", &outer, m, inner, &IID_IMarshal);
                    IUnknown_Release(m);
                }
                /* Set guest handler h1, corrupt h1->lpVtbl, then replace via InternalCAggIdSetHandler -> no crash */
                hr = pSetHandler(inner, (IUnknown *)&h1);
                CHECK(hr == S_OK && h1.refs == 2, "InternalCAggIdSetHandler(h1) hr=%#lx refs=%ld",
                      (unsigned long)hr, h1.refs);
                h1.lpVtbl = NULL;
                hr = pSetHandler(inner, (IUnknown *)&h2);
                CHECK(hr == S_OK && h2.refs == 2, "InternalCAggIdSetHandler(replace corrupt h1) hr=%#lx refs=%ld",
                      (unsigned long)hr, h2.refs);
                h1.lpVtbl = &g_outer_vtbl;

                /* Unwind in old handler Release() under AppCall must be caught cleanly by VEH without leaking agg */
                h2.release_fault = 2;
                g_veh_code = 0;
                if (setjmp(g_veh_jb) == 0) {
                    g_veh_armed = 1;
                    (void)pSetHandler(inner, NULL);
                    g_veh_armed = 0;
                }
                h2.release_fault = 0;
                CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "InternalCAggIdSetHandler(old AV) code=%#lx",
                      (unsigned long)g_veh_code);

                IUnknown_Release(inner);
            }
        }
    }

    /* AviFileImpl (avifil32.dll) */
    {
        GuestOuter outer;
        outer_init(&outer);
        IUnknown *inner = NULL;
        hr = create_via_dll("avifil32.dll", &kCLSID_AVIFile, (IUnknown *)&outer, &IID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "AviFile agg create hr=%#lx", (unsigned long)hr);
        if (inner) {
            IUnknown *af = NULL;
            hr = IUnknown_QueryInterface(inner, &kIID_IAVIFile, (void **)&af);
            CHECK(hr == S_OK && af != NULL, "AviFile QI(IAVIFile) hr=%#lx", (unsigned long)hr);
            if (af) {
                CHECK(outer.refs == 2, "AviFile: %ld references of the outer object with IAVIFile", outer.refs);
                exercise_delegating_iface("AviFileImpl", &outer, af, inner, &kIID_IAVIFile);
                IUnknown_Release(af);
                CHECK(outer.refs == 1, "AviFile: %ld references of the outer object after Release", outer.refs);
            }
            IUnknown_Release(inner);
        }
    }

#ifdef __x86_64__
    /* amdxc64!AmdExtD3DCreateInterface */
    {
        HMODULE hamd = LoadLibraryA("amdxc64.dll");
        CHECK(hamd != NULL, "LoadLibraryA(amdxc64.dll)");
        if (hamd) {
            typedef HRESULT (__cdecl *amd_create_t)(IUnknown *, const GUID *, void **);
            amd_create_t fn = (amd_create_t)GetProcAddress(hamd, "AmdExtD3DCreateInterface");
            CHECK(fn != NULL, "GetProcAddress(AmdExtD3DCreateInterface)");
            if (fn) {
                GuestOuter outer;
                outer_init(&outer);
                outer.lpVtbl = NULL;
                void *outp = (void *)(uintptr_t)0x1234;
                hr = fn((IUnknown *)&outer, &kIID_IAmdExtAntiLagApi, &outp);
                CHECK(hr == E_FAIL && outp == NULL, "amdxc64 AntiLag bad outer hr=%#lx", (unsigned long)hr);

                /* FfxApi with bad outer should still succeed with wmma_fp8=false and zero crash */
                IUnknown *ffx = NULL;
                hr = fn((IUnknown *)&outer, &kIID_IAmdExtFfxApi, (void **)&ffx);
                CHECK(hr == S_OK && ffx != NULL, "amdxc64 FfxApi bad outer hr=%#lx", (unsigned long)hr);
                if (ffx) IUnknown_Release(ffx);

                /* Guest AV inside outer QI under AppCall */
                outer.lpVtbl = &g_outer_vtbl;
                outer.qi_fault = 2;
                g_veh_code = 0;
                if (setjmp(g_veh_jb) == 0) {
                    void *tmp = NULL;
                    g_veh_armed = 1;
                    (void)fn((IUnknown *)&outer, &kIID_IAmdExtAntiLagApi, &tmp);
                    g_veh_armed = 0;
                }
                outer.qi_fault = 0;
                CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "amdxc64 AntiLag outer AV code=%#lx",
                      (unsigned long)g_veh_code);
            }
        }
    }
#endif
}

/* ---- 2. NULL-REFIID QueryInterface & factory guard tests ---- */

static void test_null_refiid_guards(void)
{
    /* propsys: MemStoreFactory, PropSystemFactory, PropertyDescriptionListImpl */
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibraryA(propsys.dll)");
    if (hps) {
        dll_gco_t gco = (dll_gco_t)GetProcAddress(hps, "DllGetClassObject");
        if (gco) {
            IUnknown *f1 = NULL, *f2 = NULL;
            if (SUCCEEDED(gco(&kCLSID_InMemoryPropertyStore, &IID_IClassFactory, (void **)&f1)) && f1) {
                check_null_refiid_qi("propsys/MemStoreFactory", f1);
                IUnknown_Release(f1);
            } else {
                CHECK(0, "propsys DllGetClassObject(InMemoryPropertyStore) failed");
            }
            if (SUCCEEDED(gco(&kCLSID_PropertySystem, &IID_IClassFactory, (void **)&f2)) && f2) {
                check_null_refiid_qi("propsys/PropSystemFactory", f2);
                IUnknown_Release(f2);
            } else {
                CHECK(0, "propsys DllGetClassObject(PropertySystem) failed");
            }
        }
        typedef HRESULT (WINAPI *ps_list_t)(LPCWSTR, REFIID, void **);
        ps_list_t pslist = (ps_list_t)GetProcAddress(hps, "PSGetPropertyDescriptionListFromString");
        if (pslist) {
            IUnknown *lst = NULL;
            HRESULT hr = pslist(L"prop:System.Title", &kIID_IPropertyDescriptionList, (void **)&lst);
            CHECK(hr == S_OK && lst != NULL, "PSGetPropertyDescriptionListFromString hr=%#lx", (unsigned long)hr);
            if (lst) {
                check_null_refiid_qi("propsys/PropertyDescriptionList", lst);
                IUnknown_Release(lst);
            }
        }
    }

    /* coremessaging: DispatcherQueueController, DispatcherQueue, Timer, ShutdownAsyncAction */
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibraryA(coremessaging.dll)");
    if (hcm) {
        typedef struct { DWORD dwSize; int threadType; int apartmentType; } DqOpts;
        typedef HRESULT (WINAPI *cdqc_t)(DqOpts, void **);
        cdqc_t cdqc = (cdqc_t)GetProcAddress(hcm, "CreateDispatcherQueueController");
        CHECK(cdqc != NULL, "GetProcAddress(CreateDispatcherQueueController)");
        if (cdqc) {
            DqOpts opts = { sizeof(DqOpts), 2 /* DQTYPE_THREAD_CURRENT */, 0 };
            typedef struct IDqc_ IDqc_;
            typedef struct {
                HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDqc_ *, REFIID, void **);
                ULONG   (STDMETHODCALLTYPE *AddRef)(IDqc_ *);
                ULONG   (STDMETHODCALLTYPE *Release)(IDqc_ *);
                HRESULT (STDMETHODCALLTYPE *GetIids)(IDqc_ *, ULONG *, GUID **);
                HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(IDqc_ *, void **);
                HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(IDqc_ *, int *);
                HRESULT (STDMETHODCALLTYPE *get_DispatcherQueue)(IDqc_ *, void **);
                HRESULT (STDMETHODCALLTYPE *ShutdownQueueAsync)(IDqc_ *, void **);
            } IDqcVtbl_;
            struct IDqc_ { const IDqcVtbl_ *lpVtbl; };

            typedef struct IDq_ IDq_;
            typedef struct {
                HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDq_ *, REFIID, void **);
                ULONG   (STDMETHODCALLTYPE *AddRef)(IDq_ *);
                ULONG   (STDMETHODCALLTYPE *Release)(IDq_ *);
                HRESULT (STDMETHODCALLTYPE *GetIids)(IDq_ *, ULONG *, GUID **);
                HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(IDq_ *, void **);
                HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(IDq_ *, int *);
                HRESULT (STDMETHODCALLTYPE *CreateTimer)(IDq_ *, void **);
            } IDqVtbl_;
            struct IDq_ { const IDqVtbl_ *lpVtbl; };

            IDqc_ *ctrl = NULL;
            HRESULT hr = cdqc(opts, (void **)&ctrl);
            CHECK(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueController hr=%#lx", (unsigned long)hr);
            if (ctrl) {
                check_null_refiid_qi("coremessaging/Controller", (IUnknown *)ctrl);
                IDq_ *dq = NULL;
                if (SUCCEEDED(ctrl->lpVtbl->get_DispatcherQueue(ctrl, (void **)&dq)) && dq) {
                    check_null_refiid_qi("coremessaging/Queue", (IUnknown *)dq);
                    IUnknown *tmr = NULL;
                    if (SUCCEEDED(dq->lpVtbl->CreateTimer(dq, (void **)&tmr)) && tmr) {
                        check_null_refiid_qi("coremessaging/Timer", tmr);
                        IUnknown_Release(tmr);
                    }
                    dq->lpVtbl->Release(dq);
                }
                IUnknown *act = NULL;
                if (SUCCEEDED(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (void **)&act)) && act) {
                    check_null_refiid_qi("coremessaging/ShutdownAsyncAction", act);
                    IUnknown_Release(act);
                }
                ctrl->lpVtbl->Release(ctrl);
            }
        }
    }

    /* ddraw: DDImpl<B>::QueryInterface */
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibraryA(ddraw.dll)");
    if (hdd) {
        typedef HRESULT (WINAPI *ddc_t)(GUID *, void **, IUnknown *);
        ddc_t ddc = (ddc_t)GetProcAddress(hdd, "DirectDrawCreate");
        if (ddc) {
            IUnknown *dd = NULL;
            HRESULT hr = ddc(NULL, (void **)&dd, NULL);
            CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
            if (dd) {
                check_null_refiid_qi("ddraw/DDImpl", dd);
                IUnknown_Release(dd);
            }
        }
    }

    /* quartz / dshow / qedit: Graph, BaseFilter, SystemClock, MemoryAllocator, SampleGrabber */
    {
        IUnknown *graph = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FilterGraphNoThread, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IFilterGraph, (void **)&graph);
        CHECK(hr == S_OK && graph != NULL, "CoCreateInstance(FilterGraphNoThread) hr=%#lx", (unsigned long)hr);
        if (graph) {
            check_null_refiid_qi("quartz/Graph", graph);
            IUnknown_Release(graph);
        }

        IUnknown *nr = NULL;
        hr = CoCreateInstance(&kCLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER,
                              &kIID_IBaseFilter, (void **)&nr);
        CHECK(hr == S_OK && nr != NULL, "CoCreateInstance(NullRenderer) hr=%#lx", (unsigned long)hr);
        if (nr) {
            check_null_refiid_qi("dshow/BaseFilter", nr);
            IUnknown_Release(nr);
        }

        /* ClassFactory::CreateInstance with NULL REFIID on aggregatable dshow/qedit/quartz factories */
        const CLSID *fac_clsids[] = {
            &kCLSID_SystemClock, &kCLSID_MemoryAllocator, &kCLSID_NullRenderer,
            &kCLSID_SampleGrabber, &kCLSID_FilterGraphNoThread,
        };
        const char *fac_names[] = {
            "SystemClock", "MemoryAllocator", "NullRenderer", "SampleGrabber", "FilterGraphNoThread",
        };
        for (size_t i = 0; i < sizeof(fac_clsids) / sizeof(fac_clsids[0]); i++) {
            IClassFactory *cf = NULL;
            hr = CoGetClassObject(fac_clsids[i], CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(%s) hr=%#lx", fac_names[i], (unsigned long)hr);
            if (cf) {
                void *outp = (void *)(uintptr_t)0x1234;
                hr = IClassFactory_CreateInstance(cf, NULL, (REFIID)NULL, &outp);
                CHECK(hr == E_POINTER && outp == NULL, "%s CF::CreateInstance(NULL iid) hr=%#lx out=%p",
                      fac_names[i], (unsigned long)hr, outp);
                IClassFactory_Release(cf);
            }
        }
    }

    /* evr / mfformat: EvrVideoMixer & EvrVideoPresenter */
    HMODULE hevr = LoadLibraryA("evr.dll");
    if (hevr) {
        typedef HRESULT (WINAPI *mf_evr_t)(IUnknown *, REFIID, REFIID, void **);
        mf_evr_t mk_mix = (mf_evr_t)GetProcAddress(hevr, "MFCreateVideoMixer");
        mf_evr_t mk_pres = (mf_evr_t)GetProcAddress(hevr, "MFCreateVideoPresenter");
        if (mk_mix) {
            IUnknown *mix = NULL;
            HRESULT hr = mk_mix(NULL, &kIID_IDirect3DDevice9, &IID_IUnknown, (void **)&mix);
            CHECK(hr == S_OK && mix != NULL, "MFCreateVideoMixer hr=%#lx", (unsigned long)hr);
            if (mix) {
                check_null_refiid_qi("mfformat/EvrVideoMixer", mix);
                IUnknown_Release(mix);
            }
        }
        if (mk_pres) {
            IUnknown *pres = NULL;
            HRESULT hr = mk_pres(NULL, &kIID_IDirect3DDevice9, &kIID_IMFVideoPresenter, (void **)&pres);
            CHECK(hr == S_OK && pres != NULL, "MFCreateVideoPresenter hr=%#lx", (unsigned long)hr);
            if (pres) {
                check_null_refiid_qi("mfformat/EvrVideoPresenter", pres);
                IUnknown_Release(pres);
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, bc_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    test_ftm_and_tearoff();
    test_std_dispatch();
    test_dsound_fx();
    test_hlink_ext_services();
    test_dshow_base_filter();
    test_p2_p4_satellites();
    test_ole32_psfactory_and_combase_avifile();
    test_null_refiid_guards();

    if (vh) RemoveVectoredExceptionHandler(vh);
    CoUninitialize();

    if (fails) {
        printf("TEST_WAVE_BC_COM_OUTER_1439 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_BC_COM_OUTER_1439 OK\n");
    return 0;
}
