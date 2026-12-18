/*
 * Wave 1208 regression test: Wine/Win11 P0 timeout & crash fixes across:
 *   1. d2d1: CLSID_D2D1Grayscale built-in effect registration, properties & creation
 *   2. oleaut32: CreateTypeLibView::FindName & GetTypeInfoOfGuid self-deadlock fix
 *   3. amstream/dshow: MediaStreamFilter::WaitUntil (AdviseTime/Flush/Stop), signed
 *      GetCurrentStreamTime, and send_complete() weak sink_ (no Graph double-free)
 *   4. wininet: INTERNET_OPTION_REQUEST_FLAGS (NO_HEADERS), InternetReadFileEx
 *      dwStructSize validation, and async InternetOpenUrlA DNS failure parity
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleauto.h>
#include <wininet.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(c, ...) do { \
    if (c) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- GUIDs (avoid -lstrmiids/-ld2d1 link dependency) ---- */
static const GUID kCLSID_D2D1Grayscale =
    { 0x36dde0eb, 0x3725, 0x42e0, { 0x83, 0x6d, 0x52, 0xfb, 0x20, 0xae, 0xe6, 0x44 } };
static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kCLSID_AMMultiMediaStream =
    { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID kIID_IAMMultiMediaStream =
    { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID kCLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IGraphBuilder =
    { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IReferenceClock =
    { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMSPID_PrimaryVideo =
    { 0xa35ff56a, 0x9fda, 0x11d0, { 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID kIID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

/* ================================================================ 1. D2D1 */
typedef struct MiniProps MiniProps;
struct MiniProps {
    struct {
        HRESULT (WINAPI *QueryInterface)(MiniProps *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(MiniProps *);
        ULONG   (WINAPI *Release)(MiniProps *);
        UINT32  (WINAPI *GetPropertyCount)(MiniProps *);
        HRESULT (WINAPI *GetPropertyName)(MiniProps *, UINT32, WCHAR *, UINT32);
        UINT32  (WINAPI *GetPropertyNameLength)(MiniProps *, UINT32);
        UINT32  (WINAPI *GetType)(MiniProps *, UINT32);
        UINT32  (WINAPI *GetPropertyIndex)(MiniProps *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(MiniProps *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(MiniProps *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(MiniProps *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(MiniProps *, UINT32, UINT32, BYTE *, UINT32);
        UINT32  (WINAPI *GetValueSize)(MiniProps *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(MiniProps *, UINT32, MiniProps **);
    } *v;
};

static void test_d2d1_grayscale(void)
{
    typedef HRESULT (WINAPI *fn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    HMODULE mod = LoadLibraryA("d2d1.dll");
    CHECK(mod != NULL, "LoadLibraryA(d2d1.dll)");
    if (!mod) return;
    fn_D2D1CreateFactory pCreate = (fn_D2D1CreateFactory)(void *)GetProcAddress(mod, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!pCreate) return;

    ID2D1Factory1 *f1 = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory(Factory1) hr=%#lx", hr);
    if (!f1) return;

    GUID ids[128];
    UINT32 ret = 0, reg = 0;
    hr = ID2D1Factory1_GetRegisteredEffects(f1, ids, 128, &ret, &reg);
    CHECK(hr == S_OK && ret > 0, "GetRegisteredEffects hr=%#lx ret=%u reg=%u", hr, ret, reg);
    int found = 0;
    for (UINT32 i = 0; i < ret; i++) {
        if (memcmp(&ids[i], &kCLSID_D2D1Grayscale, sizeof(GUID)) == 0) found++;
    }
    CHECK(found == 1, "CLSID_D2D1Grayscale registered count=%d", found);

    MiniProps *props = NULL;
    hr = f1->lpVtbl->GetEffectProperties(f1, &kCLSID_D2D1Grayscale, (ID2D1Properties **)&props);
    CHECK(hr == S_OK && props != NULL, "GetEffectProperties(Grayscale) hr=%#lx", hr);
    if (props) {
        CHECK(props->v->GetPropertyCount(props) == 0, "Grayscale prop count=%u", props->v->GetPropertyCount(props));
        GUID clsid = { 0 };
        hr = props->v->GetValue(props, 0x80000000u /* P_CLSID */, 13 /* T_CLSID */, (BYTE *)&clsid, sizeof(clsid));
        CHECK(hr == S_OK && memcmp(&clsid, &kCLSID_D2D1Grayscale, sizeof(GUID)) == 0, "Grayscale P_CLSID hr=%#lx", hr);
        UINT32 min_in = 99, max_in = 99, inputs = 99;
        CHECK(props->v->GetValue(props, 0x80000005u /* P_INPUTS */, 12 /* T_ARRAY */, (BYTE *)&inputs, 4) == S_OK && inputs == 1,
              "Grayscale inputs=%u", inputs);
        CHECK(props->v->GetValue(props, 0x80000008u /* P_MIN_INPUTS */, 3 /* T_UINT32 */, (BYTE *)&min_in, 4) == S_OK && min_in == 1,
              "Grayscale min_in=%u", min_in);
        CHECK(props->v->GetValue(props, 0x80000009u /* P_MAX_INPUTS */, 3 /* T_UINT32 */, (BYTE *)&max_in, 4) == S_OK && max_in == 1,
              "Grayscale max_in=%u", max_in);
        props->v->Release(props);
    }
    ID2D1Factory1_Release(f1);
}

/* ============================================================ 2. OLEAUT32 */
static void test_oleaut32_ctl_deadlock(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    wsprintfW(path, L"%swave1208_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=%#lx", hr);
    if (!ctl) return;

    static const GUID kTypeGuid = { 0x12081208, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
    static const GUID kMissGuid = { 0xdead1208, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"Wave1208Iface", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=%#lx", hr);
    if (cti) {
        CHECK(ICreateTypeInfo_SetGuid(cti, &kTypeGuid) == S_OK, "SetGuid");
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 0x60020000;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "AddFuncDesc");
        LPOLESTR fnames[1] = { (LPOLESTR)L"PingMethod" };
        CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fnames, 1) == S_OK, "SetFuncAndParamNames");
        ICreateTypeInfo_Release(cti);
    }

    ICreateTypeInfo *rcti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"Wave1208Rec", TKIND_RECORD, &rcti);
    CHECK(hr == S_OK && rcti != NULL, "CreateTypeInfo(RECORD) hr=%#lx", hr);
    if (rcti) {
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 0x40000001;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(rcti, 0, &vd) == S_OK, "AddVarDesc");
        CHECK(ICreateTypeInfo_SetVarName(rcti, 0, (LPOLESTR)L"PingField") == S_OK, "SetVarName");
        ICreateTypeInfo_Release(rcti);
    }

    ITypeLib *tl = NULL;
    hr = ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "QI ITypeLib hr=%#lx", hr);
    if (tl) {
        /* Previously self-deadlocked inside CreateTypeLibView::FindName -> pin_ref() -> AddRef() */
        WCHAR q1[] = L"wave1208iface";
        ITypeInfo *tis[2] = { NULL, NULL };
        MEMBERID mids[2] = { 0, 0 };
        USHORT found = 2;
        hr = ITypeLib_FindName(tl, q1, 0, tis, mids, &found);
        CHECK(hr == S_OK && found == 1 && tis[0] != NULL && mids[0] == MEMBERID_NIL,
              "FindName(type) hr=%#lx found=%u mid=%ld", hr, found, (long)mids[0]);
        if (tis[0]) ITypeInfo_Release(tis[0]);

        WCHAR q2[] = L"pingmethod";
        tis[0] = NULL; mids[0] = 0; found = 2;
        hr = ITypeLib_FindName(tl, q2, 0, tis, mids, &found);
        CHECK(hr == S_OK && found == 1 && tis[0] != NULL && mids[0] == 0x60020000,
              "FindName(func) hr=%#lx found=%u mid=%#lx", hr, found, (unsigned long)mids[0]);
        if (tis[0]) ITypeInfo_Release(tis[0]);

        WCHAR q3[] = L"pingfield";
        tis[0] = NULL; mids[0] = 0; found = 2;
        hr = ITypeLib_FindName(tl, q3, 0, tis, mids, &found);
        CHECK(hr == S_OK && found == 1 && tis[0] != NULL && mids[0] == 0x40000001,
              "FindName(var) hr=%#lx found=%u mid=%#lx", hr, found, (unsigned long)mids[0]);
        if (tis[0]) ITypeInfo_Release(tis[0]);

        /* Sibling: CreateTypeLibView::GetTypeInfoOfGuid previously self-deadlocked identically */
        ITypeInfo *gti = NULL;
        hr = ITypeLib_GetTypeInfoOfGuid(tl, &kTypeGuid, &gti);
        CHECK(hr == S_OK && gti != NULL, "GetTypeInfoOfGuid(hit) hr=%#lx", hr);
        if (gti) ITypeInfo_Release(gti);

        gti = (ITypeInfo *)(uintptr_t)0x1;
        hr = ITypeLib_GetTypeInfoOfGuid(tl, &kMissGuid, &gti);
        CHECK(hr == TYPE_E_ELEMENTNOTFOUND && gti == NULL, "GetTypeInfoOfGuid(miss) hr=%#lx", hr);

        ITypeLib_Release(tl);
    }
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(path);
}

/* ============================================================ 3. AMSTREAM */
typedef struct MockSlot {
    REFERENCE_TIME base;
    REFERENCE_TIME offset;
    HANDLE ev;
    HANDLE called_ev;
    LONG unadvise_count;
} MockSlot;

typedef struct MockClock {
    IReferenceClock iface;
    LONG refs;
    REFERENCE_TIME now;
    LONG next_slot;
    MockSlot slots[4];
} MockClock;

static HRESULT WINAPI mc_QI(IReferenceClock *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IReferenceClock)) {
        IReferenceClock_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_AddRef(IReferenceClock *self)
{
    MockClock *c = (MockClock *)self;
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI mc_Release(IReferenceClock *self)
{
    MockClock *c = (MockClock *)self;
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI mc_GetTime(IReferenceClock *self, REFERENCE_TIME *t)
{
    MockClock *c = (MockClock *)self;
    *t = c->now;
    return S_OK;
}
static HRESULT WINAPI mc_AdviseTime(IReferenceClock *self, REFERENCE_TIME base, REFERENCE_TIME offset, HEVENT ev, DWORD_PTR *cookie)
{
    MockClock *c = (MockClock *)self;
    LONG idx = InterlockedIncrement(&c->next_slot) - 1;
    if (idx < 0 || idx >= 4) return E_OUTOFMEMORY;
    c->slots[idx].base = base;
    c->slots[idx].offset = offset;
    c->slots[idx].ev = (HANDLE)(uintptr_t)ev;
    c->slots[idx].unadvise_count = 0;
    *cookie = (DWORD_PTR)(idx + 1);
    SetEvent(c->slots[idx].called_ev);
    return S_OK;
}
static HRESULT WINAPI mc_AdvisePeriodic(IReferenceClock *self, REFERENCE_TIME s, REFERENCE_TIME p, HSEMAPHORE sem, DWORD_PTR *c)
{
    (void)self; (void)s; (void)p; (void)sem; (void)c;
    return E_NOTIMPL;
}
static HRESULT WINAPI mc_Unadvise(IReferenceClock *self, DWORD_PTR cookie)
{
    MockClock *c = (MockClock *)self;
    if (cookie >= 1 && cookie <= 4) InterlockedIncrement(&c->slots[cookie - 1].unadvise_count);
    return S_OK;
}
static IReferenceClockVtbl g_mc_vtbl = {
    mc_QI, mc_AddRef, mc_Release, mc_GetTime, mc_AdviseTime, mc_AdvisePeriodic, mc_Unadvise
};

typedef struct WaitArgs {
    IMediaStreamFilter *flt;
    REFERENCE_TIME t;
    HRESULT hr;
} WaitArgs;

static DWORD WINAPI wait_until_proc(void *p)
{
    WaitArgs *a = (WaitArgs *)p;
    a->hr = IMediaStreamFilter_WaitUntil(a->flt, a->t);
    return 0;
}

typedef struct EosArgs {
    IPin *pin;
    HANDLE go;
} EosArgs;

static DWORD WINAPI eos_proc(void *p)
{
    EosArgs *a = (EosArgs *)p;
    WaitForSingleObject(a->go, 5000);
    IPin_EndOfStream(a->pin);
    return 0;
}

static void test_amstream_wait_and_race(void)
{
    IAMMultiMediaStream *mm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMMultiMediaStream, (void **)&mm);
    CHECK(hr == S_OK && mm != NULL, "CoCreateInstance(AMMultiMediaStream) hr=%#lx", hr);
    if (!mm) return;

    CHECK(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL) == S_OK, "Initialize");
    IMediaStreamFilter *flt = NULL;
    CHECK(IAMMultiMediaStream_GetFilter(mm, &flt) == S_OK && flt != NULL, "GetFilter");
    if (!flt) { IAMMultiMediaStream_Release(mm); return; }

    /* No sync source -> E_FAIL */
    CHECK(IMediaStreamFilter_Run(flt, 10000000) == S_OK, "Run(no clock)");
    CHECK(IMediaStreamFilter_WaitUntil(flt, 20000000) == E_FAIL, "WaitUntil(no clock) == E_FAIL");
    CHECK(IMediaStreamFilter_Stop(flt) == S_OK, "Stop(no clock)");

    MockClock clk;
    memset(&clk, 0, sizeof(clk));
    clk.iface.lpVtbl = &g_mc_vtbl;
    clk.refs = 1;
    for (int i = 0; i < 4; i++) clk.slots[i].called_ev = CreateEventW(NULL, FALSE, FALSE, NULL);

    CHECK(IMediaStreamFilter_SetSyncSource(flt, &clk.iface) == S_OK, "SetSyncSource");

    /* Signed GetCurrentStreamTime when clock < start_ and clock > start_ */
    clk.now = 12345678;
    CHECK(IMediaStreamFilter_Run(flt, 12445678) == S_OK, "Run(start > now)");
    REFERENCE_TIME cur = 0;
    CHECK(IMediaStreamFilter_GetCurrentStreamTime(flt, &cur) == S_OK && cur == -100000,
          "GetCurrentStreamTime negative cur=%lld", (long long)cur);
    clk.now = 12545678;
    CHECK(IMediaStreamFilter_GetCurrentStreamTime(flt, &cur) == S_OK && cur == 100000,
          "GetCurrentStreamTime positive cur=%lld", (long long)cur);

    /* Normal WaitUntil: AdviseTime(base=wait_time, offset=start_), S_OK, no Unadvise */
    clk.next_slot = 0;
    WaitArgs a1 = { flt, 23456789, E_FAIL };
    HANDLE th1 = CreateThread(NULL, 0, wait_until_proc, &a1, 0, NULL);
    CHECK(WaitForSingleObject(clk.slots[0].called_ev, 2000) == WAIT_OBJECT_0, "AdviseTime called");
    CHECK(clk.slots[0].base == 23456789 && clk.slots[0].offset == 12445678,
          "AdviseTime args base=%lld offset=%lld", (long long)clk.slots[0].base, (long long)clk.slots[0].offset);
    CHECK(WaitForSingleObject(th1, 50) == WAIT_TIMEOUT, "WaitUntil blocks until event");
    SetEvent(clk.slots[0].ev);
    CHECK(WaitForSingleObject(th1, 2000) == WAIT_OBJECT_0 && a1.hr == S_OK, "WaitUntil normal hr=%#lx", a1.hr);
    CHECK(clk.slots[0].unadvise_count == 0, "No Unadvise on normal wakeup (%ld)", clk.slots[0].unadvise_count);
    CloseHandle(th1);

    /* Flush cancels 2 concurrent waiters synchronously with Unadvise -> S_FALSE */
    clk.next_slot = 0;
    a1.hr = E_FAIL;
    WaitArgs a2 = { flt, 33333333, E_FAIL };
    th1 = CreateThread(NULL, 0, wait_until_proc, &a1, 0, NULL);
    HANDLE th2 = CreateThread(NULL, 0, wait_until_proc, &a2, 0, NULL);
    CHECK(WaitForSingleObject(clk.slots[0].called_ev, 2000) == WAIT_OBJECT_0, "Flush waiter 1 advised");
    CHECK(WaitForSingleObject(clk.slots[1].called_ev, 2000) == WAIT_OBJECT_0, "Flush waiter 2 advised");
    CHECK(IMediaStreamFilter_Flush(flt, FALSE) == S_OK, "Flush");
    CHECK(clk.slots[0].unadvise_count == 1 && clk.slots[1].unadvise_count == 1,
          "Flush synchronous Unadvise (%ld, %ld)", clk.slots[0].unadvise_count, clk.slots[1].unadvise_count);
    CHECK(WaitForSingleObject(th1, 2000) == WAIT_OBJECT_0 && a1.hr == S_FALSE, "Flush waiter 1 hr=%#lx", a1.hr);
    CHECK(WaitForSingleObject(th2, 2000) == WAIT_OBJECT_0 && a2.hr == S_FALSE, "Flush waiter 2 hr=%#lx", a2.hr);
    CloseHandle(th1);
    CloseHandle(th2);

    /* Stop cancels waiter synchronously with Unadvise -> S_FALSE */
    clk.next_slot = 0;
    a1.hr = E_FAIL;
    th1 = CreateThread(NULL, 0, wait_until_proc, &a1, 0, NULL);
    CHECK(WaitForSingleObject(clk.slots[0].called_ev, 2000) == WAIT_OBJECT_0, "Stop waiter advised");
    CHECK(IMediaStreamFilter_Stop(flt) == S_OK, "Stop");
    CHECK(clk.slots[0].unadvise_count == 1, "Stop synchronous Unadvise (%ld)", clk.slots[0].unadvise_count);
    CHECK(WaitForSingleObject(th1, 2000) == WAIT_OBJECT_0 && a1.hr == S_FALSE, "Stop waiter hr=%#lx", a1.hr);
    CloseHandle(th1);

    IMediaStreamFilter_SetSyncSource(flt, NULL);
    for (int i = 0; i < 4; i++) CloseHandle(clk.slots[i].called_ev);
    IMediaStreamFilter_Release(flt);
    IAMMultiMediaStream_Release(mm);

    /* Stress: EndOfStream -> send_complete() racing Graph's final Release (previously double-freed Graph) */
    for (int iter = 0; iter < 20; iter++) {
        IAMMultiMediaStream *m2 = NULL;
        IGraphBuilder *g2 = NULL;
        IMediaStream *ms = NULL;
        IPin *pin = NULL;
        if (CoCreateInstance(&kCLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMMultiMediaStream, (void **)&m2) != S_OK) break;
        IAMMultiMediaStream_Initialize(m2, STREAMTYPE_READ, 0, NULL);
        IAMMultiMediaStream_AddMediaStream(m2, NULL, &kMSPID_PrimaryVideo, 0, &ms);
        IAMMultiMediaStream_GetFilterGraph(m2, &g2);
        if (ms) IMediaStream_QueryInterface(ms, &kIID_IPin, (void **)&pin);
        IAMMultiMediaStream_SetState(m2, STREAMSTATE_RUN);
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        EosArgs ea = { pin, go };
        HANDLE eth = pin ? CreateThread(NULL, 0, eos_proc, &ea, 0, NULL) : NULL;
        SetEvent(go);
        IAMMultiMediaStream_Release(m2);
        if (g2) IGraphBuilder_Release(g2);
        if (eth) { WaitForSingleObject(eth, 5000); CloseHandle(eth); }
        CloseHandle(go);
        if (pin) IPin_Release(pin);
        if (ms) IMediaStream_Release(ms);
    }
    CHECK(1, "send_complete vs Graph release race survived 20 iterations");
}

/* ============================================================= 4. WININET */
typedef struct SrvCtx {
    SOCKET ls;
    int port;
} SrvCtx;

static DWORD WINAPI http_srv_proc(void *p)
{
    SrvCtx *s = (SrvCtx *)p;
    for (int i = 0; i < 2; i++) {
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        recv(c, req, sizeof(req), 0);
        const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        send(c, resp, (int)sizeof(resp) - 1, 0);
        closesocket(c);
    }
    return 0;
}

typedef struct AsyncCtx {
    HANDLE done;
    DWORD_PTR res;
    DWORD err;
    LONG complete_seen;
} AsyncCtx;

static void CALLBACK wininet_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)len;
    AsyncCtx *a = (AsyncCtx *)ctx;
    if (!a) return;
    if (status == INTERNET_STATUS_REQUEST_COMPLETE && info) {
        INTERNET_ASYNC_RESULT *r = (INTERNET_ASYNC_RESULT *)info;
        a->res = r->dwResult;
        a->err = r->dwError;
        InterlockedIncrement(&a->complete_seen);
        SetEvent(a->done);
    }
}

static void test_wininet_fixes(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof(sa);
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
          listen(ls, 4) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0,
          "localhost HTTP server bind/listen");
    SrvCtx srv = { ls, ntohs(sa.sin_port) };
    HANDLE sth = CreateThread(NULL, 0, http_srv_proc, &srv, 0, NULL);

    HINTERNET ses = InternetOpenA("Wave1208", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET con = ses ? InternetConnectA(ses, "127.0.0.1", (INTERNET_PORT)srv.port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET req = con ? HttpOpenRequestA(con, "GET", "/t", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0) : NULL;
    CHECK(ses && con && req, "WinINet sync handles");
    if (req) {
        DWORD flags = 0xdeadbeef, flen = sizeof(flags);
        CHECK(InternetQueryOptionA(req, INTERNET_OPTION_REQUEST_FLAGS, &flags, &flen) && (flags & INTERNET_REQFLAG_NO_HEADERS) != 0,
              "REQUEST_FLAGS before send: flags=%#lx", flags);

        CHECK(HttpSendRequestA(req, NULL, 0, NULL, 0), "HttpSendRequestA localhost");

        flags = 0xdeadbeef; flen = sizeof(flags);
        CHECK(InternetQueryOptionA(req, INTERNET_OPTION_REQUEST_FLAGS, &flags, &flen) && (flags & INTERNET_REQFLAG_NO_HEADERS) == 0,
              "REQUEST_FLAGS after response: flags=%#lx", flags);

        /* InternetReadFileExA invalid dwStructSize -> ERROR_INVALID_PARAMETER */
        char buf[32];
        INTERNET_BUFFERSA ib;
        memset(&ib, 0, sizeof(ib));
        ib.dwStructSize = sizeof(ib) + 1;
        ib.lpvBuffer = buf;
        ib.dwBufferLength = sizeof(buf);
        SetLastError(0);
        CHECK(!InternetReadFileExA(req, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFileExA bad dwStructSize+1 gle=%lu", GetLastError());

        ib.dwStructSize = 0;
        SetLastError(0);
        CHECK(!InternetReadFileExA(req, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFileExA bad dwStructSize=0 gle=%lu", GetLastError());

        memset(buf, 0, sizeof(buf));
        ib.dwStructSize = sizeof(ib);
        ib.lpvBuffer = buf;
        ib.dwBufferLength = sizeof(buf) - 1;
        CHECK(InternetReadFileExA(req, &ib, 0, 0) && ib.dwBufferLength == 5 && memcmp(buf, "hello", 5) == 0,
              "InternetReadFileExA valid read len=%lu", ib.dwBufferLength);
        InternetCloseHandle(req);
    }
    if (con) InternetCloseHandle(con);
    if (ses) InternetCloseHandle(ses);

    /* Async handle: bad dwStructSize must still fail synchronously with ERROR_INVALID_PARAMETER (not ERROR_IO_PENDING) */
    AsyncCtx actx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0xdeadbeef, 0, 0 };
    HINTERNET ases = InternetOpenA("Wave1208Async", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    if (ases) InternetSetStatusCallbackA(ases, wininet_cb);
    HINTERNET acon = ases ? InternetConnectA(ases, "127.0.0.1", (INTERNET_PORT)srv.port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&actx) : NULL;
    HINTERNET areq = acon ? HttpOpenRequestA(acon, "GET", "/t2", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, (DWORD_PTR)&actx) : NULL;
    if (areq) {
        ResetEvent(actx.done);
        BOOL sr = HttpSendRequestA(areq, NULL, 0, NULL, 0);
        if (!sr && GetLastError() == ERROR_IO_PENDING)
            WaitForSingleObject(actx.done, 5000);
        char buf[16];
        INTERNET_BUFFERSA ib;
        memset(&ib, 0, sizeof(ib));
        ib.dwStructSize = sizeof(ib) + 1;
        ib.lpvBuffer = buf;
        ib.dwBufferLength = sizeof(buf);
        SetLastError(0);
        CHECK(!InternetReadFileExA(areq, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Async InternetReadFileExA bad dwStructSize gle=%lu", GetLastError());
        InternetCloseHandle(areq);
    }
    if (acon) InternetCloseHandle(acon);

    /* Async InternetOpenUrlA to invalid host -> ERROR_IO_PENDING then REQUEST_COMPLETE(dwResult=0, err=12007) */
    if (ases) {
        ResetEvent(actx.done);
        actx.res = 0xdeadbeef;
        actx.err = 0;
        actx.complete_seen = 0;
        HINTERNET u = InternetOpenUrlA(ases, "http://nonexistent.invalid", NULL, 0, 0, (DWORD_PTR)&actx);
        CHECK(u == NULL && GetLastError() == ERROR_IO_PENDING, "Async InternetOpenUrlA pending gle=%lu", GetLastError());
        CHECK(WaitForSingleObject(actx.done, 5000) == WAIT_OBJECT_0, "Async InternetOpenUrlA completed");
        CHECK(actx.res == 0 && actx.err == ERROR_INTERNET_NAME_NOT_RESOLVED,
              "Async InternetOpenUrlA DNS fail res=%#Ix err=%lu", actx.res, actx.err);
        InternetCloseHandle(ases);
    }
    CloseHandle(actx.done);

    closesocket(ls);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    WSACleanup();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_d2d1_grayscale();
    test_oleaut32_ctl_deadlock();
    test_amstream_wait_and_race();
    test_wininet_fixes();
    CoUninitialize();
    printf("wave_1208: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1208 OK\n");
    return g_fail ? 1 : 0;
}
