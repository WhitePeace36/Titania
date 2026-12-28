/*
 * test_h27_com_media_1440.c — Bug Hunt 27 COM / WinRT / Shell / Media / Audio / Input / DirectPlay
 * regression tests (dual-arch x86_64 & i386, <= 5 s):
 *   1. P0-1 dshow.h BaseFilter::cond_wait_until: Suspend/Resume & TerminateThread while blocked in
 *      NullRenderer Receive() does not deadlock Stop()/Release().
 *   2. P0-2 + P1-2 + P2-1 mfplat.cpp:
 *      - IMFSample::AddBuffer reentrant Release() of sample inside buffer->AddRef()
 *      - IMFSample::ConvertToContiguousBuffer unwritable out pointer -> E_POINTER
 *      - IMFMediaEventQueue::QueueEvent reentrant Release() of queue inside ev->AddRef()
 *      - MFPropertyStore::SetValue accepts > 4096 properties (4100)
 *   3. P0-2 mfsession.cpp:
 *      - StandardQualityManager::NotifyTopology reentrant Release() inside topo->AddRef()
 *   4. P0-2 + P1-2 ole32_moniker.cpp:
 *      - CompositeMoniker::rest() reentrant Release() of composite inside parts[0]->AddRef()
 *   5. P0-2 oleclip.cpp:
 *      - ClipDataObject::GetDataHere reentrant Release() of clipboard object inside source->GetDataHere()
 *   6. P1-1 avrt.cpp:
 *      - AvRtWaitOnThreadOrderingGroup under SuspendThread/ResumeThread + TerminateThread does not deadlock
 *        or leak OrderCtx/OrderGroup on subsequent create/delete.
 *   7. P1-1 dstorage.cpp:
 *      - IDStorageQueue native worker thread clean wait & close.
 *   8. P1-2 propsys.cpp:
 *      - MemoryPropertyStore::GetPropertyStoreForKeys SEH unwind during guest factory QueryInterface.
 *   9. P2-1 cap removals:
 *      - oleaut32 DispCallFunc accepts > 1024 arguments (1100)
 *      - dplay DirectPlayLobby::CreateCompoundAddress accepts > 256 elements (300)
 *      - xaudio2_9 X3DAudioCalculate evaluates > 4096-point distance curve (5000)
 *      - shdocvw CLSID_InternetShortcut IPropertyStorage accepts > 4096 property names (4200)
 *      - mfplat MFTRegisterLocalByCLSID accepts > 4096-WCHAR name (4200)
 *      - winmm waveOutGetVolume handles numeric device ID >= 64 cleanly
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H27_UNWIND 0xE027BB01u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h27_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H27_UNWIND)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

typedef HRESULT (WINAPI *fn_QI)(void *, REFIID, void **);
typedef ULONG   (WINAPI *fn_AddRef)(void *);
typedef ULONG   (WINAPI *fn_Release)(void *);
static ULONG com_rel(void *p) { return ((fn_Release)(*(void ***)p)[2])(p); }

/* =========================================================================
 * 1. P0-1 dshow.h: NullRenderer Receive() blocked in cond_wait() + TerminateThread
 * ========================================================================= */
static const GUID kCLSID_NullRenderer = { 0xC1F400A4, 0x3F08, 0x11D3, { 0x9F, 0x0B, 0x00, 0x60, 0x08, 0x03, 0x9E, 0x37 } };
static const GUID kIID_IBaseFilter    = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IPin           = { 0x56A86891, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMemInputPin   = { 0x56A8689D, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kMEDIATYPE_Stream   = { 0xE436EB83, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MT_T;

typedef struct { void **vtbl; LONG refs; } DummyPin;
static HRESULT WINAPI dpin_qi(void *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IPin)) {
        InterlockedIncrement(&((DummyPin *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dpin_ar(void *s) { return (ULONG)InterlockedIncrement(&((DummyPin *)s)->refs); }
static ULONG WINAPI dpin_rl(void *s) { return (ULONG)InterlockedDecrement(&((DummyPin *)s)->refs); }
static HRESULT WINAPI dpin_dir(void *s, int *dir) { (void)s; *dir = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI dpin_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_dpin_vtbl[18] = {
    (void *)dpin_qi, (void *)dpin_ar, (void *)dpin_rl,
    (void *)dpin_stub, (void *)dpin_stub, (void *)dpin_stub,
    (void *)dpin_stub, (void *)dpin_stub, (void *)dpin_stub,
    (void *)dpin_dir,  (void *)dpin_stub, (void *)dpin_stub,
    (void *)dpin_stub, (void *)dpin_stub, (void *)dpin_stub,
    (void *)dpin_stub, (void *)dpin_stub, (void *)dpin_stub
};

typedef struct { void **vtbl; LONG refs; BYTE data[16]; } DummySample;
static HRESULT WINAPI dsmp_qi(void *s, REFIID r, void **o)
{
    (void)r;
    InterlockedIncrement(&((DummySample *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG WINAPI dsmp_ar(void *s) { return (ULONG)InterlockedIncrement(&((DummySample *)s)->refs); }
static ULONG WINAPI dsmp_rl(void *s) { return (ULONG)InterlockedDecrement(&((DummySample *)s)->refs); }
static HRESULT WINAPI dsmp_getptr(void *s, BYTE **pp) { *pp = ((DummySample *)s)->data; return S_OK; }
static LONG WINAPI dsmp_getsize(void *s) { (void)s; return 16; }
static HRESULT WINAPI dsmp_gettime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; *a = 0; *b = 100000; return S_OK; }
static HRESULT WINAPI dsmp_settime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dsmp_false(void *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI dsmp_ok(void *s, BOOL b) { (void)s; (void)b; return S_OK; }
static LONG WINAPI dsmp_actual(void *s) { (void)s; return 16; }
static HRESULT WINAPI dsmp_setactual(void *s, LONG n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI dsmp_getmt(void *s, AM_MT_T **mt) { (void)s; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI dsmp_setmt(void *s, AM_MT_T *mt) { (void)s; (void)mt; return S_OK; }

static void *g_dsmp_vtbl[19] = {
    (void *)dsmp_qi, (void *)dsmp_ar, (void *)dsmp_rl,
    (void *)dsmp_getptr, (void *)dsmp_getsize, (void *)dsmp_gettime, (void *)dsmp_settime,
    (void *)dsmp_false, (void *)dsmp_ok, (void *)dsmp_false, (void *)dsmp_ok,
    (void *)dsmp_actual, (void *)dsmp_setactual, (void *)dsmp_getmt, (void *)dsmp_setmt,
    (void *)dsmp_false, (void *)dsmp_ok, (void *)dsmp_gettime, (void *)dsmp_settime
};

typedef struct {
    void *mem_in;
    DummySample *smp;
    HANDLE entered_ev;
} DShowRecvArg;

static DWORD WINAPI dshow_recv_thread(LPVOID p)
{
    DShowRecvArg *a = (DShowRecvArg *)p;
    typedef HRESULT (WINAPI *recv_fn)(void *, void *);
    recv_fn fn = (recv_fn)(*(void ***)a->mem_in)[6];
    SetEvent(a->entered_ev);
    /* Preroll + second sample blocks in BaseFilter::cond_wait(). */
    fn(a->mem_in, a->smp);
    fn(a->mem_in, a->smp);
    return 0;
}

static void test_dshow_cond_wait_terminate(void)
{
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "NullRenderer CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    typedef HRESULT (WINAPI *find_pin_fn)(void *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *state_fn)(void *);
    void *pin = NULL;
    hr = ((find_pin_fn)(*(void ***)flt)[11])(flt, L"In", &pin);
    CHECK(SUCCEEDED(hr) && pin != NULL, "FindPin('In') hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pin) {
        DummyPin dpin = { g_dpin_vtbl, 1 };
        AM_MT_T mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = kMEDIATYPE_Stream;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 16;
        typedef HRESULT (WINAPI *recv_conn_fn)(void *, void *, const AM_MT_T *);
        hr = ((recv_conn_fn)(*(void ***)pin)[4])(pin, &dpin, &mt);
        CHECK(SUCCEEDED(hr), "ReceiveConnection hr=0x%08lx", (unsigned long)hr);

        void *mem_in = NULL;
        hr = ((fn_QI)(*(void ***)pin)[0])(pin, &kIID_IMemInputPin, &mem_in);
        CHECK(SUCCEEDED(hr) && mem_in != NULL, "QI IMemInputPin hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mem_in) {
            hr = ((state_fn)(*(void ***)flt)[5])(flt); /* Pause */
            CHECK(SUCCEEDED(hr), "NullRenderer Pause hr=0x%08lx", (unsigned long)hr);

            DummySample smp;
            memset(&smp, 0, sizeof(smp));
            smp.vtbl = g_dsmp_vtbl;
            smp.refs = 1;
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DShowRecvArg arg = { mem_in, &smp, ev };
            HANDLE th = CreateThread(NULL, 0, dshow_recv_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread dshow_recv");
            if (th) {
                DWORD w = WaitForSingleObject(ev, 2000);
                CHECK(w == WAIT_OBJECT_0, "dshow_recv entered wait w=%lu", (unsigned long)w);
                Sleep(30);
                /* Must suspend/resume cleanly (tt_cond_wait_look) and survive TerminateThread without deadlocking cond_mu_! */
                DWORD sr = SuspendThread(th);
                CHECK(sr != (DWORD)-1, "SuspendThread dshow waiter");
                ResumeThread(th);
                BOOL tk = TerminateThread(th, 0x1234);
                CHECK(tk, "TerminateThread dshow waiter");
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            CloseHandle(ev);

            /* If cond_mu_ had been held via raw pthread_mutex_lock, Stop() would deadlock forever here. */
            hr = ((state_fn)(*(void ***)flt)[4])(flt); /* Stop */
            CHECK(SUCCEEDED(hr), "NullRenderer Stop after TerminateThread hr=0x%08lx", (unsigned long)hr);
            com_rel(mem_in);
        }
        com_rel(pin);
    }
    com_rel(flt);
}

/* =========================================================================
 * 2. P0-2 + P1-2 + P2-1: mfplat & mfsession reentrant Release + probes + caps
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *target;
    int released;
} ReentObj;

static HRESULT WINAPI robj_qi(void *s, REFIID r, void **o)
{
    (void)r;
    InterlockedIncrement(&((ReentObj *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG WINAPI robj_ar(void *s)
{
    ReentObj *o = (ReentObj *)s;
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->target && !o->released) {
        o->released = 1;
        com_rel(o->target);
    }
    return r;
}
static ULONG WINAPI robj_rl(void *s) { return (ULONG)InterlockedDecrement(&((ReentObj *)s)->refs); }
static HRESULT WINAPI robj_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_robj_vtbl[48];

static void init_robj_vtbl(void)
{
    g_robj_vtbl[0] = (void *)robj_qi;
    g_robj_vtbl[1] = (void *)robj_ar;
    g_robj_vtbl[2] = (void *)robj_rl;
    for (int i = 3; i < 48; i++) g_robj_vtbl[i] = (void *)robj_stub;
}

static void test_mfplat_and_mfsession(void)
{
    HMODULE hmf = LoadLibraryW(L"mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *startup_fn)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_fn)(void);
    typedef HRESULT (WINAPI *csmp_fn)(void **);
    typedef HRESULT (WINAPI *cevq_fn)(void **);
    typedef HRESULT (WINAPI *cps_fn)(void **);
    startup_fn pStartup = (startup_fn)GetProcAddress(hmf, "MFStartup");
    shutdown_fn pShutdown = (shutdown_fn)GetProcAddress(hmf, "MFShutdown");
    csmp_fn pCreateSample = (csmp_fn)GetProcAddress(hmf, "MFCreateSample");
    cevq_fn pCreateEvQ = (cevq_fn)GetProcAddress(hmf, "MFCreateEventQueue");
    cps_fn pCreatePS = (cps_fn)GetProcAddress(hmf, "CreatePropertyStore");

    if (pStartup) pStartup(0x00020070u, 0);

    /* 2a. Sample::AddBuffer reentrant Release + ConvertToContiguousBuffer E_POINTER probe */
    if (pCreateSample) {
        void *smp = NULL;
        HRESULT hr = pCreateSample(&smp);
        CHECK(SUCCEEDED(hr) && smp != NULL, "MFCreateSample hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && smp) {
            typedef HRESULT (WINAPI *conv_fn)(void *, void **);
            hr = ((conv_fn)(*(void ***)smp)[41])(smp, (void **)(uintptr_t)0x10);
            CHECK(hr == E_POINTER, "ConvertToContiguousBuffer(bad out) expected E_POINTER got 0x%08lx", (unsigned long)hr);

            ReentObj buf = { g_robj_vtbl, 1, smp, 0 };
            typedef HRESULT (WINAPI *addbuf_fn)(void *, void *);
            hr = ((addbuf_fn)(*(void ***)smp)[42])(smp, &buf);
            CHECK(SUCCEEDED(hr) && buf.released == 1, "AddBuffer reentrant Release hr=0x%08lx rel=%d", (unsigned long)hr, buf.released);
            /* Sample was released reentrantly; buf refcount must be back to 1 after sample destruction! */
            CHECK(buf.refs == 1, "AddBuffer buf refs=%ld after sample drop", (long)buf.refs);
        }
    }

    /* 2b. EventQueue::QueueEvent reentrant Release */
    if (pCreateEvQ) {
        void *q = NULL;
        HRESULT hr = pCreateEvQ(&q);
        CHECK(SUCCEEDED(hr) && q != NULL, "MFCreateEventQueue hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && q) {
            ReentObj ev = { g_robj_vtbl, 1, q, 0 };
            typedef HRESULT (WINAPI *qev_fn)(void *, void *);
            hr = ((qev_fn)(*(void ***)q)[6])(q, &ev);
            CHECK(SUCCEEDED(hr) && ev.released == 1, "QueueEvent reentrant Release hr=0x%08lx rel=%d", (unsigned long)hr, ev.released);
            CHECK(ev.refs == 1, "QueueEvent ev refs=%ld after queue drop", (long)ev.refs);
        }
    }

    /* 2c. MFPropertyStore::SetValue past 4096 items (4100) */
    if (pCreatePS) {
        void *ps = NULL;
        HRESULT hr = pCreatePS(&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "mfplat CreatePropertyStore hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ps) {
            typedef struct { GUID fmtid; DWORD pid; } PKEY_T;
            typedef struct { WORD vt; WORD r1, r2, r3; union { ULONG ulVal; uint64_t pad; }; } PV_T;
            typedef HRESULT (WINAPI *getcnt_fn)(void *, DWORD *);
            typedef HRESULT (WINAPI *setval_fn)(void *, const PKEY_T *, const PV_T *);
            setval_fn pSet = (setval_fn)(*(void ***)ps)[6];
            getcnt_fn pCnt = (getcnt_fn)(*(void ***)ps)[3];
            PKEY_T pk;
            memset(&pk, 0, sizeof(pk));
            pk.fmtid.Data1 = 0x12345678u;
            PV_T pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_UI4;
            int ok_cnt = 0;
            for (DWORD i = 1; i <= 4100; i++) {
                pk.pid = i;
                pv.ulVal = i;
                if (SUCCEEDED(pSet(ps, &pk, &pv))) ok_cnt++;
            }
            DWORD cnt = 0;
            pCnt(ps, &cnt);
            CHECK(ok_cnt == 4100 && cnt == 4100, "MFPropertyStore >4096: ok=%d cnt=%lu", ok_cnt, (unsigned long)cnt);
            com_rel(ps);
        }
    }

    /* 2d. MFTRegisterLocalByCLSID with >4096-WCHAR name */
    {
        typedef HRESULT (WINAPI *reg_fn)(const GUID *, const GUID *, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *);
        typedef HRESULT (WINAPI *unreg_fn)(GUID);
        reg_fn pReg = (reg_fn)GetProcAddress(hmf, "MFTRegisterLocalByCLSID");
        unreg_fn pUnreg = (unreg_fn)GetProcAddress(hmf, "MFTUnregisterLocalByCLSID");
        if (pReg && pUnreg) {
            WCHAR *long_name = (WCHAR *)malloc(4202 * sizeof(WCHAR));
            CHECK(long_name != NULL, "malloc long_name");
            if (long_name) {
                for (int i = 0; i < 4200; i++) long_name[i] = L'A';
                long_name[4200] = 0;
                GUID clsid = { 0xCAFE2701, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                GUID cat   = { 0xCAFE2702, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                HRESULT hr = pReg(&clsid, &cat, long_name, 1, 0, NULL, 0, NULL);
                CHECK(SUCCEEDED(hr), "MFTRegisterLocalByCLSID 4200-char name hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    hr = pUnreg(clsid);
                    CHECK(SUCCEEDED(hr), "MFTUnregisterLocalByCLSID hr=0x%08lx", (unsigned long)hr);
                }
                free(long_name);
            }
        }
    }

    /* 3. mfsession StandardQualityManager::NotifyTopology reentrant Release */
    HMODULE hmf2 = LoadLibraryW(L"mf.dll");
    if (hmf2) {
        typedef HRESULT (WINAPI *qm_fn)(void **);
        qm_fn pCreateQM = (qm_fn)GetProcAddress(hmf2, "MFCreateStandardQualityManager");
        if (pCreateQM) {
            void *qm = NULL;
            HRESULT hr = pCreateQM(&qm);
            CHECK(SUCCEEDED(hr) && qm != NULL, "MFCreateStandardQualityManager hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && qm) {
                ReentObj topo = { g_robj_vtbl, 1, qm, 0 };
                typedef HRESULT (WINAPI *nt_fn)(void *, void *);
                hr = ((nt_fn)(*(void ***)qm)[3])(qm, &topo);
                CHECK(SUCCEEDED(hr) && topo.released == 1, "NotifyTopology reentrant Release hr=0x%08lx rel=%d", (unsigned long)hr, topo.released);
                CHECK(topo.refs == 1, "NotifyTopology topo refs=%ld", (long)topo.refs);
            }
        }
        FreeLibrary(hmf2);
    }

    if (pShutdown) pShutdown();
    FreeLibrary(hmf);
}

/* =========================================================================
 * 4. P0-2 + P1-2 ole32_moniker.cpp: CompositeMoniker::rest() reentrant Release
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *comp_to_release;
    int armed;
    int released;
} ReentMon;

static HRESULT WINAPI rmon_qi(void *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((ReentMon *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rmon_ar(void *s)
{
    ReentMon *m = (ReentMon *)s;
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->armed && m->comp_to_release && !m->released) {
        m->released = 1;
        com_rel(m->comp_to_release);
    }
    return r;
}
static ULONG WINAPI rmon_rl(void *s) { return (ULONG)InterlockedDecrement(&((ReentMon *)s)->refs); }
static HRESULT WINAPI rmon_compose(void *s, void *r, BOOL only_if, void **out)
{
    (void)s; (void)r; (void)only_if; *out = NULL;
    return MK_E_NEEDGENERIC;
}
static HRESULT WINAPI rmon_issys(void *s, DWORD *k) { (void)s; *k = 0; return S_FALSE; }
static HRESULT WINAPI rmon_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_rmon_vtbl[23];
static void init_rmon_vtbl(void)
{
    g_rmon_vtbl[0] = (void *)rmon_qi;
    g_rmon_vtbl[1] = (void *)rmon_ar;
    g_rmon_vtbl[2] = (void *)rmon_rl;
    for (int i = 3; i < 23; i++) g_rmon_vtbl[i] = (void *)rmon_stub;
    g_rmon_vtbl[11] = (void *)rmon_compose; /* ComposeWith */
    g_rmon_vtbl[22] = (void *)rmon_issys;   /* IsSystemMoniker */
}

static void test_ole32_moniker_rest(void)
{
    ReentMon m0 = { g_rmon_vtbl, 1, NULL, 0, 0 };
    IMoniker *m1 = NULL, *m2 = NULL, *c12 = NULL, *comp = NULL;
    HRESULT hr = CreateItemMoniker(L"!", L"item1", &m1);
    CHECK(SUCCEEDED(hr) && m1, "CreateItemMoniker1 hr=0x%08lx", (unsigned long)hr);
    hr = CreateItemMoniker(L"!", L"item2", &m2);
    CHECK(SUCCEEDED(hr) && m2, "CreateItemMoniker2 hr=0x%08lx", (unsigned long)hr);
    if (!m1 || !m2) { if (m1) IMoniker_Release(m1); if (m2) IMoniker_Release(m2); return; }

    hr = CreateGenericComposite((IMoniker *)&m0, m1, &c12);
    CHECK(SUCCEEDED(hr) && c12, "CreateGenericComposite(m0,m1) hr=0x%08lx", (unsigned long)hr);
    if (c12) {
        hr = CreateGenericComposite(c12, m2, &comp);
        CHECK(SUCCEEDED(hr) && comp, "CreateGenericComposite(c12,m2) hr=0x%08lx", (unsigned long)hr);
        IMoniker_Release(c12);
    }
    IMoniker_Release(m1);
    IMoniker_Release(m2);
    if (!comp) return;

    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        /* BindToObject calls rest() which AddRefs parts[0] (m0); m0->AddRef() releases comp's last ref! */
        m0.comp_to_release = comp;
        m0.armed = 1;
        void *out = NULL;
        hr = IMoniker_BindToObject(comp, bc, NULL, &IID_IUnknown, &out);
        CHECK(m0.released == 1, "CompositeMoniker::rest reentrant Release triggered=%d hr=0x%08lx", m0.released, (unsigned long)hr);
        if (out) com_rel(out);
        IBindCtx_Release(bc);
    } else {
        IMoniker_Release(comp);
    }
    CHECK(m0.refs == 1, "CompositeMoniker m0 refs=%ld after drop", (long)m0.refs);
}

/* =========================================================================
 * 5. P0-2 oleclip.cpp: ClipDataObject::GetDataHere reentrant Release
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IDataObject *clip_to_release;
    int released;
} ReentDataObj;

static HRESULT WINAPI rdo_qi(void *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((ReentDataObj *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rdo_ar(void *s) { return (ULONG)InterlockedIncrement(&((ReentDataObj *)s)->refs); }
static ULONG WINAPI rdo_rl(void *s) { return (ULONG)InterlockedDecrement(&((ReentDataObj *)s)->refs); }
static HRESULT WINAPI rdo_getdata(void *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI rdo_getdatahere(void *s, FORMATETC *f, STGMEDIUM *m)
{
    (void)f; (void)m;
    ReentDataObj *d = (ReentDataObj *)s;
    if (d->clip_to_release && !d->released) {
        d->released = 1;
        IDataObject_Release(d->clip_to_release);
    }
    return E_FAIL; /* Force ClipDataObject::GetDataHere to fall through and touch `this` */
}
static HRESULT WINAPI rdo_qgd(void *s, FORMATETC *f) { (void)s; (void)f; return S_OK; }
typedef struct { void **vtbl; LONG refs; int pos; } DummyEnumFmt;
static HRESULT WINAPI def_qi(void *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&((DummyEnumFmt *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI def_ar(void *s) { return (ULONG)InterlockedIncrement(&((DummyEnumFmt *)s)->refs); }
static ULONG WINAPI def_rl(void *s) { return (ULONG)InterlockedDecrement(&((DummyEnumFmt *)s)->refs); }
static HRESULT WINAPI def_next(void *s, ULONG celt, FORMATETC *rg, ULONG *got)
{
    DummyEnumFmt *e = (DummyEnumFmt *)s;
    if (got) *got = 0;
    if (e->pos == 0 && celt >= 1 && rg) {
        memset(rg, 0, sizeof(*rg));
        rg->cfFormat = CF_UNICODETEXT;
        rg->dwAspect = DVASPECT_CONTENT;
        rg->lindex = -1;
        rg->tymed = TYMED_HGLOBAL;
        e->pos = 1;
        if (got) *got = 1;
        return celt == 1 ? S_OK : S_FALSE;
    }
    return S_FALSE;
}
static HRESULT WINAPI def_skip(void *s, ULONG c) { ((DummyEnumFmt *)s)->pos += (int)c; return S_FALSE; }
static HRESULT WINAPI def_reset(void *s) { ((DummyEnumFmt *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI def_clone(void *s, void **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static void *g_def_vtbl[7] = {
    (void *)def_qi, (void *)def_ar, (void *)def_rl,
    (void *)def_next, (void *)def_skip, (void *)def_reset, (void *)def_clone
};
static DummyEnumFmt g_def_obj = { g_def_vtbl, 1, 0 };

static HRESULT WINAPI rdo_enum(void *s, DWORD dir, void **pp)
{
    (void)s;
    if (dir != DATADIR_GET) { *pp = NULL; return E_NOTIMPL; }
    g_def_obj.pos = 0;
    InterlockedIncrement(&g_def_obj.refs);
    *pp = &g_def_obj;
    return S_OK;
}
static HRESULT WINAPI rdo_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_rdo_vtbl[12] = {
    (void *)rdo_qi, (void *)rdo_ar, (void *)rdo_rl,
    (void *)rdo_getdata, (void *)rdo_getdatahere, (void *)rdo_qgd,
    (void *)rdo_stub, (void *)rdo_stub, (void *)rdo_enum,
    (void *)rdo_stub, (void *)rdo_stub, (void *)rdo_stub
};

static void test_oleclip_getdatahere(void)
{
    ReentDataObj src = { g_rdo_vtbl, 1, NULL, 0 };
    HRESULT hr = OleSetClipboard((IDataObject *)&src);
    CHECK(SUCCEEDED(hr), "OleSetClipboard hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IDataObject *clip = NULL;
    hr = OleGetClipboard(&clip);
    CHECK(SUCCEEDED(hr) && clip != NULL, "OleGetClipboard hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && clip) {
        src.clip_to_release = clip;
        FORMATETC fe;
        memset(&fe, 0, sizeof(fe));
        fe.cfFormat = CF_UNICODETEXT;
        fe.dwAspect = DVASPECT_CONTENT;
        fe.lindex = -1;
        fe.tymed = TYMED_HGLOBAL;
        STGMEDIUM sm;
        memset(&sm, 0, sizeof(sm));
        sm.tymed = TYMED_HGLOBAL;
        sm.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 64);
        hr = IDataObject_GetDataHere(clip, &fe, &sm);
        CHECK(src.released == 1, "ClipDataObject::GetDataHere reentrant Release triggered=%d hr=0x%08lx", src.released, (unsigned long)hr);
        if (sm.hGlobal) GlobalFree(sm.hGlobal);
    }
    OleSetClipboard(NULL);
    CHECK(src.refs == 1, "oleclip src refs=%ld after OleSetClipboard(NULL)", (long)src.refs);
}

/* =========================================================================
 * 6. P1-1 avrt.cpp: AvRtWaitOnThreadOrderingGroup Suspend + TerminateThread
 * ========================================================================= */
typedef BOOL (WINAPI *avrt_create_fn)(HANDLE *, LARGE_INTEGER *, GUID *, LARGE_INTEGER *);
typedef BOOL (WINAPI *avrt_join_fn)(HANDLE *, GUID *, BOOL);
typedef BOOL (WINAPI *avrt_wait_fn)(HANDLE);
typedef BOOL (WINAPI *avrt_del_fn)(HANDLE);

typedef struct {
    avrt_join_fn pJoin;
    avrt_wait_fn pWait;
    GUID gid;
    HANDLE ready_ev;
} AvrtWaitArg;

static DWORD WINAPI avrt_wait_thread(LPVOID p)
{
    AvrtWaitArg *a = (AvrtWaitArg *)p;
    HANDLE ctx = NULL;
    if (a->pJoin(&ctx, &a->gid, FALSE) && ctx) {
        SetEvent(a->ready_ev);
        a->pWait(ctx);
    } else {
        SetEvent(a->ready_ev);
    }
    return 0;
}

static void test_avrt_wait_suspend_terminate(void)
{
    HMODULE hav = LoadLibraryW(L"avrt.dll");
    CHECK(hav != NULL, "LoadLibrary avrt.dll");
    if (!hav) return;
    avrt_create_fn pCreate = (avrt_create_fn)GetProcAddress(hav, "AvRtCreateThreadOrderingGroup");
    avrt_join_fn   pJoin   = (avrt_join_fn)GetProcAddress(hav, "AvRtJoinThreadOrderingGroup");
    avrt_wait_fn   pWait   = (avrt_wait_fn)GetProcAddress(hav, "AvRtWaitOnThreadOrderingGroup");
    avrt_del_fn    pDel    = (avrt_del_fn)GetProcAddress(hav, "AvRtDeleteThreadOrderingGroup");
    CHECK(pCreate && pJoin && pWait && pDel, "avrt exports resolved");
    if (pCreate && pJoin && pWait && pDel) {
        HANDLE parent_ctx = NULL;
        LARGE_INTEGER period, timeout;
        period.QuadPart = 100000;   /* 10 ms */
        timeout.QuadPart = -1;      /* infinite */
        GUID gid;
        memset(&gid, 0, sizeof(gid));
        BOOL ok = pCreate(&parent_ctx, &period, &gid, &timeout);
        CHECK(ok && parent_ctx != NULL, "AvRtCreateThreadOrderingGroup ok=%d err=%lu", ok, (unsigned long)GetLastError());
        if (ok && parent_ctx) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            AvrtWaitArg arg = { pJoin, pWait, gid, ev };
            HANDLE th = CreateThread(NULL, 0, avrt_wait_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread avrt_wait_thread");
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep(30);
                DWORD sr = SuspendThread(th);
                CHECK(sr != (DWORD)-1, "SuspendThread avrt waiter");
                ResumeThread(th);
                BOOL tk = TerminateThread(th, 0x5678);
                CHECK(tk, "TerminateThread avrt waiter");
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            CloseHandle(ev);
            CHECK(pDel(parent_ctx), "AvRtDeleteThreadOrderingGroup after waiter termination");

            /* Create/delete a second group to exercise to_reap_retired() under to_lock */
            HANDLE ctx2 = NULL;
            GUID gid2;
            memset(&gid2, 0, sizeof(gid2));
            BOOL ok2 = pCreate(&ctx2, &period, &gid2, &timeout);
            CHECK(ok2 && ctx2 != NULL, "AvRt second group after reap");
            if (ok2 && ctx2) CHECK(pDel(ctx2), "AvRtDelete second group");
        }
    }
    FreeLibrary(hav);
}

/* =========================================================================
 * 7. P1-1 dstorage.cpp: IDStorageQueue worker_loop clean create/close
 * ========================================================================= */
static const GUID kIID_IDStorageFactory = { 0x6924EA0C, 0xC3CD, 0x4826, { 0xB1, 0x0A, 0xF6, 0x4F, 0x4E, 0xD9, 0x27, 0xC1 } };
static const GUID kIID_IDStorageQueue   = { 0xCFDBD83F, 0x9E06, 0x4FDA, { 0x8E, 0xA5, 0x69, 0x04, 0x21, 0x37, 0xF4, 0x9B } };

static void test_dstorage_worker(void)
{
    HMODULE hds = LoadLibraryW(L"dstorage.dll");
    if (!hds) return;
    typedef HRESULT (WINAPI *getf_fn)(REFIID, void **);
    getf_fn pGetF = (getf_fn)GetProcAddress(hds, "DStorageGetFactory");
    if (pGetF) {
        void *fac = NULL;
        HRESULT hr = pGetF(&kIID_IDStorageFactory, &fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fac) {
            struct { uint64_t SourceType; uint16_t Capacity; int8_t Priority; const char *Name; void *Device; } desc;
            memset(&desc, 0, sizeof(desc));
            desc.SourceType = 1; /* DSTORAGE_REQUEST_SOURCE_MEMORY */
            desc.Capacity = 128; /* DSTORAGE_MIN_QUEUE_CAPACITY */
            typedef HRESULT (WINAPI *cq_fn)(void *, const void *, REFIID, void **);
            void *q = NULL;
            hr = ((cq_fn)(*(void ***)fac)[3])(fac, &desc, &kIID_IDStorageQueue, &q);
            CHECK(SUCCEEDED(hr) && q != NULL, "DStorage CreateQueue hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && q) {
                Sleep(20); /* Let native worker_loop park in tt_cond_wait_look */
                typedef void (WINAPI *close_fn)(void *);
                ((close_fn)(*(void ***)q)[12])(q); /* Close */
                com_rel(q);
            }
            com_rel(fac);
        }
    }
    FreeLibrary(hds);
}

/* =========================================================================
 * 8. P1-2 propsys.cpp: GetPropertyStoreForKeys SEH unwind
 * ========================================================================= */
static const GUID kIID_IPropertyStore        = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static const GUID kIID_IPropertyStoreFactory = { 0xBC110B6D, 0x57E8, 0x4148, { 0xA9, 0xC6, 0x91, 0x01, 0x5A, 0xB2, 0xF3, 0xA5 } };

typedef struct { void **vtbl; LONG refs; } ThrowingFactory;
static HRESULT WINAPI tf_qi(void *s, REFIID r, void **o)
{
    (void)s; (void)r; (void)o;
    RaiseException(EXC_H27_UNWIND, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI tf_ar(void *s) { return (ULONG)InterlockedIncrement(&((ThrowingFactory *)s)->refs); }
static ULONG WINAPI tf_rl(void *s) { return (ULONG)InterlockedDecrement(&((ThrowingFactory *)s)->refs); }
static void *g_tf_vtbl[4] = { (void *)tf_qi, (void *)tf_ar, (void *)tf_rl, (void *)tf_qi };

static void test_propsys_seh_unwind(void)
{
    HMODULE hps = LoadLibraryW(L"propsys.dll");
    CHECK(hps != NULL, "LoadLibrary propsys.dll");
    if (!hps) return;
    typedef HRESULT (WINAPI *ps_create_fn)(REFIID, void **);
    ps_create_fn pCreate = (ps_create_fn)GetProcAddress(hps, "PSCreateMemoryPropertyStore");
    if (pCreate) {
        void *ps = NULL;
        HRESULT hr = pCreate(&kIID_IPropertyStore, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "PSCreateMemoryPropertyStore hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ps) {
            void *psf = NULL;
            hr = ((fn_QI)(*(void ***)ps)[0])(ps, &kIID_IPropertyStoreFactory, &psf);
            if (SUCCEEDED(hr) && psf) {
                typedef struct { GUID fmtid; DWORD pid; } PKEY_T;
                PKEY_T keys[4];
                memset(keys, 0, sizeof(keys));
                for (int i = 0; i < 4; i++) keys[i].pid = (DWORD)(i + 1);
                ThrowingFactory tf = { g_tf_vtbl, 1 };
                void *out = NULL;
                typedef HRESULT (WINAPI *gps_fn)(void *, DWORD, void *, REFIID, void **);
                typedef HRESULT (WINAPI *gpsfk_fn)(void *, const PKEY_T *, UINT, DWORD, REFIID, void **);
                gps_fn pGetStore = (gps_fn)(*(void ***)psf)[3];
                gpsfk_fn pGetForKeys = (gpsfk_fn)(*(void ***)psf)[4];
                int unwound = 0;
                g_seh_tid = GetCurrentThreadId();
                if (setjmp(g_seh_jb) == 0) {
                    InterlockedExchange(&g_seh_armed, 1);
                    pGetStore(psf, 0, &tf, &kIID_IPropertyStore, &out);
                    InterlockedExchange(&g_seh_armed, 0);
                } else {
                    unwound = 1;
                }
                CHECK(unwound == 1, "propsys GetPropertyStore SEH unwound=%d", unwound);
                /* Follow-up normal call must still succeed without leak/corruption */
                hr = pGetForKeys(psf, keys, 4, 0, &kIID_IPropertyStore, &out);
                CHECK(SUCCEEDED(hr) && out != NULL, "propsys follow-up GetPropertyStoreForKeys hr=0x%08lx", (unsigned long)hr);
                if (out) com_rel(out);
                com_rel(psf);
            }
            com_rel(ps);
        }
    }
    FreeLibrary(hps);
}

/* =========================================================================
 * 9. P2-1 cap removals: DispCallFunc (>1024), dplay (>256), x3daudio (>4096),
 *    shdocvw (>4096), winmm waveOutGetVolume (>=64)
 * ========================================================================= */
static int __cdecl dummy_cdecl_many(int a0, int a1, int a2, int a3)
{
    return a0 + a1 + a2 + a3;
}

static void test_p2_cap_removals(void)
{
    /* 9a. oleaut32 DispCallFunc with n = 1100 (> 1024) */
    {
        const UINT N = 1100;
        VARTYPE *vts = (VARTYPE *)calloc(N, sizeof(VARTYPE));
        VARIANT *vals = (VARIANT *)calloc(N, sizeof(VARIANT));
        VARIANT **ptrs = (VARIANT **)calloc(N, sizeof(VARIANT *));
        CHECK(vts && vals && ptrs, "alloc DispCallFunc args");
        if (vts && vals && ptrs) {
            for (UINT i = 0; i < N; i++) {
                vts[i] = VT_I4;
                VariantInit(&vals[i]);
                vals[i].vt = VT_I4;
                vals[i].lVal = (LONG)(i + 1);
                ptrs[i] = &vals[i];
            }
            VARIANT res;
            VariantInit(&res);
            HRESULT hr = DispCallFunc(NULL, (ULONG_PTR)dummy_cdecl_many, CC_CDECL, VT_I4, N, vts, ptrs, &res);
            CHECK(SUCCEEDED(hr) && res.vt == VT_I4 && res.lVal == 10,
                  "DispCallFunc n=1100 hr=0x%08lx vt=%u lVal=%ld", (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
        }
        free(vts); free(vals); free(ptrs);
    }

    /* 9b. dplay CreateCompoundAddress with count = 300 (> 256) */
    {
        HMODULE hdp = LoadLibraryW(L"dplayx.dll");
        if (hdp) {
            typedef HRESULT (WINAPI *dplc_fn)(const GUID *, void **, void *, void *, DWORD);
            dplc_fn pCreate = (dplc_fn)GetProcAddress(hdp, "DirectPlayLobbyCreateA");
            if (pCreate) {
                void *lob = NULL;
                HRESULT hr = pCreate(NULL, &lob, NULL, NULL, 0);
                CHECK(SUCCEEDED(hr) && lob != NULL, "DirectPlayLobbyCreateA hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && lob) {
                    typedef struct { GUID guidDataType; DWORD dwDataSize; void *lpData; } DPCE_T;
                    const DWORD CNT = 300;
                    DPCE_T *elems = (DPCE_T *)calloc(CNT, sizeof(DPCE_T));
                    DWORD payload = 0x12345678u;
                    for (DWORD i = 0; i < CNT; i++) {
                        elems[i].guidDataType.Data1 = i + 1;
                        elems[i].dwDataSize = sizeof(payload);
                        elems[i].lpData = &payload;
                    }
                    typedef HRESULT (WINAPI *cca_fn)(void *, const void *, DWORD, void *, DWORD *);
                    cca_fn pCCA = (cca_fn)(*(void ***)lob)[14];
                    DWORD sz = 0;
                    hr = pCCA(lob, elems, CNT, NULL, &sz);
                    DWORD want = 24u + CNT * (20u + (DWORD)sizeof(payload));
                    CHECK(hr == (HRESULT)0x8877001Eu /* DPERR_BUFFERTOOSMALL */ && sz == want,
                          "dplay CreateCompoundAddress(300) query hr=0x%08lx sz=%lu want=%lu",
                          (unsigned long)hr, (unsigned long)sz, (unsigned long)want);
                    BYTE *buf = (BYTE *)malloc(sz);
                    if (buf) {
                        hr = pCCA(lob, elems, CNT, buf, &sz);
                        CHECK(hr == S_OK, "dplay CreateCompoundAddress(300) fill hr=0x%08lx", (unsigned long)hr);
                        free(buf);
                    }
                    free(elems);
                    com_rel(lob);
                }
            }
            FreeLibrary(hdp);
        }
    }

    /* 9c. xaudio2_9 X3DAudioCalculate with 5000-point curve (> 4096) */
    {
        HMODULE hxa = LoadLibraryW(L"xaudio2_9.dll");
        if (hxa) {
            typedef HRESULT (__cdecl *x3d_init_fn)(UINT32, float, BYTE *);
            typedef void (__cdecl *x3d_calc_fn)(const BYTE *, const void *, const void *, UINT32, void *);
            x3d_init_fn pInit = (x3d_init_fn)GetProcAddress(hxa, "X3DAudioInitialize");
            x3d_calc_fn pCalc = (x3d_calc_fn)GetProcAddress(hxa, "X3DAudioCalculate");
            if (pInit && pCalc) {
                BYTE handle[20] = { 0 };
                HRESULT hr = pInit(3 /* STEREO */, 343.5f, handle);
                CHECK(SUCCEEDED(hr), "X3DAudioInitialize hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    typedef struct { float x, y, z; } V3;
                    typedef struct { float Distance; float DSPSetting; } PT;
                    typedef struct { PT *pPoints; UINT32 PointCount; } CURVE;
                    typedef struct { V3 Front, Top, Pos, Vel; void *pCone; } LISTENER;
                    typedef struct {
                        void *pCone; V3 Front, Top, Pos, Vel;
                        float InnerRadius, InnerRadiusAngle;
                        UINT32 ChannelCount; float ChannelRadius; float *pChannelAzimuths;
                        CURVE *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
                        float CurveDistanceScaler, DopplerScaler;
                    } EMITTER;
                    typedef struct {
                        float *pMatrixCoefficients, *pDelayTimes;
                        UINT32 SrcChannelCount, DstChannelCount;
                        float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor;
                        float EmitterToListenerAngle, EmitterToListenerDistance;
                        float EmitterVelocityComponent, ListenerVelocityComponent;
                    } DSP;
                    const UINT32 NPTS = 5000;
                    PT *pts = (PT *)malloc(NPTS * sizeof(PT));
                    for (UINT32 i = 0; i < NPTS; i++) {
                        pts[i].Distance = (float)i / (float)(NPTS - 1);
                        pts[i].DSPSetting = 0.25f; /* constant 0.25 across entire 5000-point curve */
                    }
                    CURVE vc = { pts, NPTS };
                    LISTENER lis;
                    memset(&lis, 0, sizeof(lis));
                    lis.Front.z = 1.0f; lis.Top.y = 1.0f;
                    EMITTER em;
                    memset(&em, 0, sizeof(em));
                    em.Front.z = 1.0f; em.Top.y = 1.0f;
                    em.Pos.z = 5.0f;
                    em.ChannelCount = 1;
                    em.pVolumeCurve = &vc;
                    em.CurveDistanceScaler = 10.0f;
                    em.DopplerScaler = 1.0f;
                    float mat[2] = { -1.0f, -1.0f };
                    DSP dsp;
                    memset(&dsp, 0, sizeof(dsp));
                    dsp.pMatrixCoefficients = mat;
                    dsp.SrcChannelCount = 1;
                    dsp.DstChannelCount = 2;
                    pCalc(handle, &lis, &em, 1 /* X3DAUDIO_CALCULATE_MATRIX */, &dsp);
                    /* If curve > 4096 were rejected, fallback 1/d would yield ~1.0/0.5 instead of ~0.25/sqrt(2) (~0.177). */
                    CHECK(mat[0] > 0.05f && mat[0] < 0.30f, "X3DAudio 5000-pt curve mat[0]=%f", (double)mat[0]);
                    free(pts);
                }
            }
            FreeLibrary(hxa);
        }
    }

    /* 9d. shdocvw CLSID_InternetShortcut IPropertyStorage::WritePropertyNames > 4096 (4200) */
    {
        static const GUID kCLSID_InternetShortcut = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84, 0x88, 0x00, 0xAA, 0x00, 0x3E, 0x56, 0xF8 } };
        static const GUID kIID_IPropSetStg        = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kFMTID_Intshcut         = { 0x000214A0, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        void *pss = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IPropSetStg, &pss);
        CHECK(SUCCEEDED(hr) && pss != NULL, "CLSID_InternetShortcut QI IPropertySetStorage hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && pss) {
            typedef HRESULT (WINAPI *open_fn)(void *, const GUID *, DWORD, void **);
            void *pstg = NULL;
            hr = ((open_fn)(*(void ***)pss)[4])(pss, &kFMTID_Intshcut, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &pstg);
            CHECK(SUCCEEDED(hr) && pstg != NULL, "IPropertySetStorage::Open hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && pstg) {
                const ULONG N = 4200;
                ULONG *ids = (ULONG *)malloc(N * sizeof(ULONG));
                LPCWSTR *nms = (LPCWSTR *)malloc(N * sizeof(LPCWSTR));
                LPWSTR *out_nms = (LPWSTR *)calloc(N, sizeof(LPWSTR));
                for (ULONG i = 0; i < N; i++) { ids[i] = 100 + i; nms[i] = L"P"; }
                typedef HRESULT (WINAPI *wpn_fn)(void *, ULONG, const ULONG *, const LPCWSTR *);
                typedef HRESULT (WINAPI *rpn_fn)(void *, ULONG, const ULONG *, LPWSTR *);
                typedef HRESULT (WINAPI *dpn_fn)(void *, ULONG, const ULONG *);
                hr = ((wpn_fn)(*(void ***)pstg)[7])(pstg, N, ids, nms);
                CHECK(SUCCEEDED(hr), "shdocvw WritePropertyNames(4200) hr=0x%08lx", (unsigned long)hr);
                hr = ((rpn_fn)(*(void ***)pstg)[6])(pstg, N, ids, out_nms);
                CHECK(hr == S_OK && out_nms[4199] && wcscmp(out_nms[4199], L"P") == 0,
                      "shdocvw ReadPropertyNames(4200) hr=0x%08lx", (unsigned long)hr);
                for (ULONG i = 0; i < N; i++) if (out_nms[i]) CoTaskMemFree(out_nms[i]);
                hr = ((dpn_fn)(*(void ***)pstg)[8])(pstg, N, ids);
                CHECK(SUCCEEDED(hr), "shdocvw DeletePropertyNames(4200) hr=0x%08lx", (unsigned long)hr);
                free(ids); free(nms); free(out_nms);
                com_rel(pstg);
            }
            com_rel(pss);
        }
    }

    /* 9e. winmm waveOutGetVolume numeric device ID >= 64 */
    {
        DWORD vol = 0xDEADBEEFu;
        MMRESULT mr = waveOutGetVolume((HWAVEOUT)(uintptr_t)64, &vol);
        CHECK(mr == MMSYSERR_INVALHANDLE || mr == MMSYSERR_BADDEVICEID || mr == MMSYSERR_NOERROR,
              "waveOutGetVolume(64) mr=%u", (unsigned)mr);
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, h27_veh);
    init_robj_vtbl();
    init_rmon_vtbl();

    test_dshow_cond_wait_terminate();
    test_mfplat_and_mfsession();
    test_ole32_moniker_rest();
    test_oleclip_getdatahere();
    test_avrt_wait_suspend_terminate();
    test_dstorage_worker();
    test_propsys_seh_unwind();
    test_p2_cap_removals();

    if (veh) RemoveVectoredExceptionHandler(veh);
    OleUninitialize();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H27_COM_MEDIA_1440 OK\n");
    return g_fails ? 1 : 0;
}
