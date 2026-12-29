/*
 * test_h31_quartz_mfe_crt_1440.c — Bug Hunt 31 Media / Input / CRT / Satellite
 * regression tests (dual-arch x86_64 & i386, <= 5 s):
 *   1. P0 quartz.cpp FilterGraph this-pin across Connect, Render, RenderEx,
 *      AddSourceFilterForMoniker + AddSourceFilter bad pointers + flows_to >256 pins.
 *   2. P0/P2 mfengine.cpp MediaEngine::TransferVideoFrame this-pin + bad src/dst/border
 *      + GetStatistics / GetResourceCharacteristics bad output pointers.
 *   3. P1 devenum.cpp SetupDiGetClassImageIndex bad output pointer & PAGE_READONLY race
 *      (must not deadlock cil_lock!).
 *   4. P1/P2 mfplat.cpp EventQueue::EndGetEvent SEH unwind release of o, Sample::GetTotalLength,
 *      MFGetTimerPeriodicity, MFCreatePathFromURL bad output pointers.
 *   5. P2 mftransform.cpp MFTEnumEx / MFTEnum2 / MFTEnum / MFTGetInfo bad pointers.
 *   6. P2 dinput.cpp DirectInput8 QueryInterface bad riid / unwritable out pointer.
 *   7. P2 winmm_midi.cpp / msacm.cpp / qwave.cpp bad handle output rollback.
 *   8. P1/P2 avicap32.cpp WM_CAP_SET_VIDEOFORMAT >64 KiB cap removed & bad pointer guard.
 *   9. P3 msvcrt_extra.cpp (_searchenv_s / _wsearchenv_s) & msvcrt_io.cpp (tmpfile)
 *      with >260-char paths.
 *  10. P2/P3 p3_nobuiltin_b.cpp slbcsp CPGenKey / CPGetUserKey / CPDeriveKey bad out
 *      pointer rollback & XOR-0x36/0x5C key derivation sanity.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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

typedef ULONG (WINAPI *fn_Release)(void *);
typedef ULONG (WINAPI *fn_AddRef)(void *);
typedef HRESULT (WINAPI *fn_QI)(void *, REFIID, void **);
static ULONG com_rel(void *p) { return ((fn_Release)(*(void ***)p)[2])(p); }

static void *g_ro_page = NULL;
static void *g_no_page = NULL;

static jmp_buf g_av_jb;
static volatile LONG g_av_armed = 0;
static DWORD g_av_tid = 0;
static LONG CALLBACK h31_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_av_tid || !InterlockedCompareExchange(&g_av_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_av_armed, 0);
    longjmp(g_av_jb, 1);
}
#define CHECK_AV(call, msg) do { \
    PVOID vh_ = AddVectoredExceptionHandler(1, h31_av_veh); \
    g_av_tid = GetCurrentThreadId(); \
    volatile int hit_ = 0; \
    if (setjmp(g_av_jb) == 0) { \
        InterlockedExchange(&g_av_armed, 1); \
        (void)(call); \
        InterlockedExchange(&g_av_armed, 0); \
    } else { \
        hit_ = 1; \
    } \
    RemoveVectoredExceptionHandler(vh_); \
    CHECK(hit_ == 1, "%s (expected STATUS_ACCESS_VIOLATION)", msg); \
} while (0)

/* =========================================================================
 * 1. Quartz FilterGraph P0 this-pins + AddSourceFilter bad ptrs + flows_to >256
 * ========================================================================= */
static const GUID kCLSID_FilterGraph = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IFilterGraph2 = { 0x36B73882, 0xC2C8, 0x11CF, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID kIID_IBaseFilter   = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IPin          = { 0x56A86891, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMoniker      = { 0x0000000F, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    void *pFilter;
    int dir;
    WCHAR achName[128];
} PIN_INFO_T;

typedef struct DropPin {
    void **vtbl;
    LONG refs;
    int dir;
    void *filter;
    void *drop_graph;   /* released once inside QueryDirection / QueryPinInfo */
    int dropped;
    int drop_on_pininfo;
    struct DropPin **ic_pins;
    ULONG ic_count;
    int use_enum_mt;
} DropPin;

static HRESULT WINAPI dpin_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IPin)) {
        InterlockedIncrement(&((DropPin *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dpin_ar(void *s) { return (ULONG)InterlockedIncrement(&((DropPin *)s)->refs); }
static ULONG WINAPI dpin_rl(void *s) { return (ULONG)InterlockedDecrement(&((DropPin *)s)->refs); }
static HRESULT WINAPI dpin_connect(void *s, void *r, const void *mt) { (void)s; (void)r; (void)mt; return (HRESULT)0x80040217; /* VFW_E_CANNOT_CONNECT */ }
static HRESULT WINAPI dpin_recv(void *s, void *c, const void *mt) { (void)s; (void)c; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dpin_disc(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_connto(void *s, void **p) { (void)s; *p = NULL; return (HRESULT)0x80040209; /* VFW_E_NOT_CONNECTED */ }
static HRESULT WINAPI dpin_connmt(void *s, void *mt) { (void)s; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dpin_pininfo(void *s, PIN_INFO_T *pi)
{
    DropPin *p = (DropPin *)s;
    if (p->drop_on_pininfo && p->drop_graph && !p->dropped) {
        p->dropped = 1;
        com_rel(p->drop_graph);
    }
    memset(pi, 0, sizeof *pi);
    pi->pFilter = p->filter;
    if (pi->pFilter) ((fn_AddRef)(*(void ***)pi->pFilter)[1])(pi->pFilter);
    pi->dir = p->dir;
    pi->achName[0] = L'P';
    return S_OK;
}
static HRESULT WINAPI dpin_dir(void *s, int *dir)
{
    DropPin *p = (DropPin *)s;
    if (!p->drop_on_pininfo && p->drop_graph && !p->dropped) {
        p->dropped = 1;
        com_rel(p->drop_graph);
    }
    *dir = p->dir;
    return S_OK;
}
static HRESULT WINAPI dpin_qid(void *s, WCHAR **id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qacc(void *s, const void *mt) { (void)s; (void)mt; return S_FALSE; }
typedef struct { void **vtbl; LONG refs; } EmptyEnumMT;
static HRESULT WINAPI emt_qi(void *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; InterlockedIncrement(&((EmptyEnumMT *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI emt_ar(void *s) { return (ULONG)InterlockedIncrement(&((EmptyEnumMT *)s)->refs); }
static ULONG WINAPI emt_rl(void *s) { return (ULONG)InterlockedDecrement(&((EmptyEnumMT *)s)->refs); }
static HRESULT WINAPI emt_next(void *s, ULONG n, void **mt, ULONG *got) { (void)s; (void)n; (void)mt; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI emt_skip(void *s, ULONG n) { (void)s; (void)n; return S_FALSE; }
static HRESULT WINAPI emt_reset(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI emt_clone(void *s, void **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static void *g_emt_vtbl[7] = {
    (void *)emt_qi, (void *)emt_ar, (void *)emt_rl,
    (void *)emt_next, (void *)emt_skip, (void *)emt_reset, (void *)emt_clone
};
static EmptyEnumMT g_empty_emt = { g_emt_vtbl, 1 };

static HRESULT WINAPI dpin_enum_mt(void *s, void **out)
{
    DropPin *p = (DropPin *)s;
    if (!out) return E_POINTER;
    if (p->use_enum_mt) {
        InterlockedIncrement(&g_empty_emt.refs);
        *out = &g_empty_emt;
        return S_OK;
    }
    *out = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI dpin_qic(void *s, void **pins, ULONG *n)
{
    DropPin *p = (DropPin *)s;
    if (!p->ic_pins) return E_NOTIMPL;
    if (!pins) { *n = p->ic_count; return S_OK; }
    ULONG copy = *n < p->ic_count ? *n : p->ic_count;
    for (ULONG i = 0; i < copy; i++) {
        pins[i] = p->ic_pins[i];
        dpin_ar(pins[i]);
    }
    *n = copy;
    return S_OK;
}
static HRESULT WINAPI dpin_eos(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_bf(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_ef(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_ns(void *s, LONGLONG a, LONGLONG b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static void *g_dpin_vtbl[18] = {
    (void *)dpin_qi, (void *)dpin_ar, (void *)dpin_rl,
    (void *)dpin_connect, (void *)dpin_recv, (void *)dpin_disc,
    (void *)dpin_connto, (void *)dpin_connmt, (void *)dpin_pininfo,
    (void *)dpin_dir, (void *)dpin_qid, (void *)dpin_qacc,
    (void *)dpin_enum_mt, (void *)dpin_qic, (void *)dpin_eos,
    (void *)dpin_bf, (void *)dpin_ef, (void *)dpin_ns
};

typedef struct DummyFilter {
    void **vtbl;
    LONG refs;
} DummyFilter;
static HRESULT WINAPI dflt_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IBaseFilter)) {
        InterlockedIncrement(&((DummyFilter *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dflt_ar(void *s) { return (ULONG)InterlockedIncrement(&((DummyFilter *)s)->refs); }
static ULONG WINAPI dflt_rl(void *s) { return (ULONG)InterlockedDecrement(&((DummyFilter *)s)->refs); }
static HRESULT WINAPI dflt_stub0(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dflt_stub1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI dflt_stub2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dflt_getstate(void *s, DWORD ms, int *st) { (void)s; (void)ms; *st = 0; return S_OK; }
static HRESULT WINAPI dflt_run(void *s, LONGLONG t) { (void)s; (void)t; return S_OK; }
static void *g_dflt_vtbl[14] = {
    (void *)dflt_qi, (void *)dflt_ar, (void *)dflt_rl,
    (void *)dflt_stub1, /* GetClassID */
    (void *)dflt_stub0, /* Stop */
    (void *)dflt_stub0, /* Pause */
    (void *)dflt_run,   /* Run */
    (void *)dflt_getstate, /* GetState */
    (void *)dflt_stub1, /* SetSyncSource */
    (void *)dflt_stub1, /* GetSyncSource */
    (void *)dflt_stub1, /* EnumPins */
    (void *)dflt_stub2, /* FindPin */
    (void *)dflt_stub1, /* QueryFilterInfo */
    (void *)dflt_stub2  /* JoinFilterGraph */
};

typedef struct DropMoniker {
    void **vtbl;
    LONG refs;
    void *drop_graph;
    int dropped;
} DropMoniker;
static HRESULT WINAPI dmk_qi(void *s, REFIID r, void **o)
{
    DropMoniker *m = (DropMoniker *)s;
    if (m->drop_graph && !m->dropped) {
        m->dropped = 1;
        com_rel(m->drop_graph);
    }
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IMoniker)) {
        InterlockedIncrement(&m->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmk_ar(void *s) { return (ULONG)InterlockedIncrement(&((DropMoniker *)s)->refs); }
static ULONG WINAPI dmk_rl(void *s) { return (ULONG)InterlockedDecrement(&((DropMoniker *)s)->refs); }
static HRESULT WINAPI dmk_bind(void *s, void *a, void *b, REFIID r, void **o)
{
    (void)s; (void)a; (void)b; (void)r;
    if (o) *o = NULL;
    return E_FAIL;
}
static void *g_dmk_vtbl[10] = {
    (void *)dmk_qi, (void *)dmk_ar, (void *)dmk_rl,
    (void *)dflt_stub1, (void *)dflt_stub0, (void *)dflt_stub1,
    (void *)dflt_stub2, (void *)dflt_stub1, (void *)dmk_bind,
    (void *)dmk_bind
};

/* IFilterGraph2 vtable indices:
 * 3 AddFilter, 4 RemoveFilter, 5 EnumFilters, 6 FindFilterByName,
 * 7 ConnectDirect, 8 Reconnect, 9 Disconnect, 10 SetDefaultSyncSource,
 * 11 Connect, 12 Render, 13 RenderFile, 14 AddSourceFilter,
 * 15 SetLogFile, 16 Abort, 17 ShouldOperationContinue,
 * 18 AddSourceFilterForMoniker, 19 ReconnectEx, 20 RenderEx */
static void test_quartz_filtergraph(void)
{
    typedef HRESULT (WINAPI *fn_AddFilter)(void *, void *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_ConnectDirect)(void *, void *, void *, const void *);
    typedef HRESULT (WINAPI *fn_Connect)(void *, void *, void *);
    typedef HRESULT (WINAPI *fn_Render)(void *, void *);
    typedef HRESULT (WINAPI *fn_AddSourceFilter)(void *, const WCHAR *, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_AddSourceFilterForMoniker)(void *, void *, void *, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_RenderEx)(void *, void *, DWORD, DWORD *);

    void *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    /* Connect: guest QueryDirection drops last ref on FilterGraph */
    DropPin pout = { g_dpin_vtbl, 1, 1 /* OUTPUT */, NULL, fg, 0, 0, NULL, 0, 0 };
    DropPin pin  = { g_dpin_vtbl, 1, 0 /* INPUT  */, NULL, NULL, 0, 0, NULL, 0, 0 };
    hr = ((fn_Connect)(*(void ***)fg)[11])(fg, &pout, &pin);
    CHECK(pout.dropped == 1, "Connect dropped ref");
    CHECK(FAILED(hr), "Connect returned cleanly after last-ref drop (hr=0x%lx)", (unsigned long)hr);

    /* Render: guest QueryDirection drops last ref while UnwindLock held */
    fg = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(FilterGraph 2)");
    if (fg) {
        DropPin rp = { g_dpin_vtbl, 1, 0 /* INPUT -> fails after QueryDirection */, NULL, fg, 0, 0, NULL, 0, 0 };
        hr = ((fn_Render)(*(void ***)fg)[12])(fg, &rp);
        CHECK(rp.dropped == 1 && FAILED(hr), "Render survived last-ref drop under UnwindLock (hr=0x%lx)", (unsigned long)hr);
    }

    /* RenderEx(AM_RENDEREX_RENDERTOEXISTINGRENDERERS=1): QueryPinInfo drops last ref */
    fg = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(FilterGraph 3)");
    if (fg) {
        DropPin rxp = { g_dpin_vtbl, 1, 1, NULL, fg, 0, 1, NULL, 0, 0 };
        hr = ((fn_RenderEx)(*(void ***)fg)[20])(fg, &rxp, 1, NULL);
        CHECK(rxp.dropped == 1 && FAILED(hr), "RenderEx survived last-ref drop under UnwindLock (hr=0x%lx)", (unsigned long)hr);
    }

    /* AddSourceFilterForMoniker: moniker->QueryInterface drops last ref */
    fg = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(FilterGraph 4)");
    if (fg) {
        DropMoniker mk = { g_dmk_vtbl, 1, fg, 0 };
        void *outf = NULL;
        hr = ((fn_AddSourceFilterForMoniker)(*(void ***)fg)[18])(fg, &mk, NULL, L"m", &outf);
        CHECK(mk.dropped == 1 && FAILED(hr), "AddSourceFilterForMoniker survived last-ref drop (hr=0x%lx)", (unsigned long)hr);
    }

    /* AddSourceFilter bad file & bad out pointer + flows_to >256 pins cycle detection */
    fg = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(FilterGraph 5)");
    if (fg) {
        void *outf = NULL;
        CHECK_AV(((fn_AddSourceFilter)(*(void ***)fg)[14])(fg, (const WCHAR *)g_no_page, L"bad", &outf),
                 "AddSourceFilter unreadable file raises Win11 AV");
        hr = ((fn_AddSourceFilter)(*(void ***)fg)[14])(fg, L"C:\\nonexistent_h31.dat", L"bad", (void **)g_ro_page);
        CHECK(hr == E_POINTER, "AddSourceFilter unwritable out -> E_POINTER (got 0x%lx)", (unsigned long)hr);

        /* flows_to >256 pins: filter has 300 internal connections, target output pin is at index 299 */
        DummyFilter flt = { g_dflt_vtbl, 1 };
        hr = ((fn_AddFilter)(*(void ***)fg)[3])(fg, &flt, L"CycleFlt");
        CHECK(SUCCEEDED(hr), "AddFilter CycleFlt hr=0x%lx", (unsigned long)hr);
        DropPin dummy_out = { g_dpin_vtbl, 1, 1, &flt, NULL, 0, 0, NULL, 0, 0 };
        DropPin target_out = { g_dpin_vtbl, 1, 1, &flt, NULL, 0, 0, NULL, 0, 0 };
        DropPin *ic_arr[300];
        for (int i = 0; i < 299; i++) ic_arr[i] = &dummy_out;
        ic_arr[299] = &target_out;
        DropPin loop_in = { g_dpin_vtbl, 1, 0, &flt, NULL, 0, 0, ic_arr, 300, 0 };
        hr = ((fn_ConnectDirect)(*(void ***)fg)[7])(fg, &target_out, &loop_in, NULL);
        CHECK(hr == (HRESULT)0x80040231, "ConnectDirect flows_to >256 pins detects cycle -> VFW_E_CIRCULAR_GRAPH (got 0x%lx)", (unsigned long)hr);

        /* Connect entering splitter block (EnumMediaTypes -> S_OK) must remove Splitter on failure */
        typedef HRESULT (WINAPI *fn_FindFilter)(void *, const WCHAR *, void **);
        DropPin sp_out = { g_dpin_vtbl, 1, 1, NULL, NULL, 0, 0, NULL, 0, 1 };
        DropPin sp_in  = { g_dpin_vtbl, 1, 0, NULL, NULL, 0, 0, NULL, 0, 0 };
        hr = ((fn_Connect)(*(void ***)fg)[11])(fg, &sp_out, &sp_in);
        CHECK(FAILED(hr), "Connect splitter-rollback fails cleanly (hr=0x%lx)", (unsigned long)hr);
        void *found_sp = (void *)(uintptr_t)0x1;
        HRESULT fhr = ((fn_FindFilter)(*(void ***)fg)[6])(fg, L"Splitter", &found_sp);
        CHECK(fhr == (HRESULT)0x80040216 && found_sp == NULL,
              "Connect removes failed Splitter from graph (fhr=0x%lx ptr=%p)", (unsigned long)fhr, found_sp);
        com_rel(fg);
    }
}

/* =========================================================================
 * 2. MediaEngine::TransferVideoFrame P0 this-pin + bad guest pointers
 * ========================================================================= */
static const GUID kCLSID_MFMediaEngineClassFactory = { 0xB44392DA, 0x499B, 0x446B, { 0xA4, 0xCB, 0x00, 0x5F, 0xEA, 0xD0, 0xE6, 0xD5 } };
static const GUID kIID_IMFMediaEngineClassFactory  = { 0x4D645ACE, 0x26AA, 0x4688, { 0x9B, 0xE1, 0xDF, 0x35, 0x16, 0x99, 0x0B, 0x93 } };
static const GUID kIID_IMFMediaEngineEx            = { 0x83015EAD, 0xB1E6, 0x40D0, { 0xA9, 0x8A, 0x37, 0x14, 0x5F, 0xFE, 0x1A, 0xD1 } };
static const GUID kMF_MEDIA_ENGINE_CALLBACK        = { 0xC60381B8, 0x83A4, 0x41F8, { 0xA3, 0xD0, 0xDE, 0x05, 0x07, 0x68, 0x49, 0xA9 } };
static const GUID kMF_MEDIA_ENGINE_VIDEO_FMT       = { 0x5066893C, 0x8CF9, 0x42BC, { 0x8B, 0x8A, 0x47, 0x22, 0x12, 0xE5, 0x27, 0x26 } };

typedef struct { void **vtbl; LONG refs; } MeNotify;
static HRESULT WINAPI men_qi(void *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&((MeNotify *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI men_ar(void *s) { return (ULONG)InterlockedIncrement(&((MeNotify *)s)->refs); }
static ULONG WINAPI men_rl(void *s) { return (ULONG)InterlockedDecrement(&((MeNotify *)s)->refs); }
static HRESULT WINAPI men_ev(void *s, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)s; (void)ev; (void)p1; (void)p2; return S_OK; }
static void *g_men_vtbl[4] = { (void *)men_qi, (void *)men_ar, (void *)men_rl, (void *)men_ev };

typedef struct { void **vtbl; LONG refs; void *drop_me; int dropped; } DropSurf;
static HRESULT WINAPI dsrf_qi(void *s, REFIID r, void **o)
{
    DropSurf *ds = (DropSurf *)s;
    (void)r;
    if (o) *o = NULL;
    if (ds->drop_me && !ds->dropped) {
        ds->dropped = 1;
        com_rel(ds->drop_me);
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dsrf_ar(void *s) { return (ULONG)InterlockedIncrement(&((DropSurf *)s)->refs); }
static ULONG WINAPI dsrf_rl(void *s) { return (ULONG)InterlockedDecrement(&((DropSurf *)s)->refs); }
static void *g_dsrf_vtbl[3] = { (void *)dsrf_qi, (void *)dsrf_ar, (void *)dsrf_rl };

static void test_mfengine(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary(mfplat.dll)");
    if (!mfp) return;
    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFCreateAttributes)(void **, UINT32);
    fn_MFStartup pMFStartup = (fn_MFStartup)GetProcAddress(mfp, "MFStartup");
    fn_MFCreateAttributes pMFCreateAttributes = (fn_MFCreateAttributes)GetProcAddress(mfp, "MFCreateAttributes");
    if (!pMFStartup || !pMFCreateAttributes) return;
    CHECK(SUCCEEDED(pMFStartup(0x00020070, 0)), "MFStartup");

    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFMediaEngineClassFactory, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(MFMediaEngineClassFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    void *attrs = NULL;
    CHECK(SUCCEEDED(pMFCreateAttributes(&attrs, 4)) && attrs != NULL, "MFCreateAttributes");
    if (attrs) {
        /* IMFAttributes: 21 SetUINT32, 27 SetUnknown */
        typedef HRESULT (WINAPI *fn_SetUINT32)(void *, REFGUID, UINT32);
        typedef HRESULT (WINAPI *fn_SetUnknown)(void *, REFGUID, void *);
        static MeNotify notify = { g_men_vtbl, 1 };
        ((fn_SetUnknown)(*(void ***)attrs)[27])(attrs, &kMF_MEDIA_ENGINE_CALLBACK, &notify);
        ((fn_SetUINT32)(*(void ***)attrs)[21])(attrs, &kMF_MEDIA_ENGINE_VIDEO_FMT, 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */);

        typedef HRESULT (WINAPI *fn_CreateInstance)(void *, DWORD, void *, void **);
        typedef HRESULT (WINAPI *fn_TransferVideoFrame)(void *, void *, const void *, const RECT *, const void *);
        typedef HRESULT (WINAPI *fn_GetStatistics)(void *, DWORD, void *);
        typedef HRESULT (WINAPI *fn_GetResChar)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_Shutdown)(void *);

        void *me = NULL;
        hr = ((fn_CreateInstance)(*(void ***)fac)[3])(fac, 0, attrs, &me);
        CHECK(SUCCEEDED(hr) && me != NULL, "CreateInstance(MediaEngine) hr=0x%lx", (unsigned long)hr);
        if (me) {
            void *me_ex = NULL;
            hr = ((fn_QI)(*(void ***)me)[0])(me, &kIID_IMFMediaEngineEx, &me_ex);
            CHECK(SUCCEEDED(hr) && me_ex != NULL, "QI IMFMediaEngineEx hr=0x%lx", (unsigned long)hr);
            if (me_ex) {
                /* IMFMediaEngineEx: 42 Shutdown, 43 TransferVideoFrame, 46 GetStatistics, 52 GetResourceCharacteristics */
                DropSurf noop_s = { g_dsrf_vtbl, 1, NULL, 0 };
                CHECK_AV(((fn_TransferVideoFrame)(*(void ***)me_ex)[43])(me_ex, &noop_s, g_no_page, NULL, NULL),
                         "TransferVideoFrame bad src raises Win11 AV");
                CHECK_AV(((fn_TransferVideoFrame)(*(void ***)me_ex)[43])(me_ex, &noop_s, NULL, (const RECT *)g_no_page, NULL),
                         "TransferVideoFrame bad dst raises Win11 AV");
                CHECK_AV(((fn_TransferVideoFrame)(*(void ***)me_ex)[43])(me_ex, &noop_s, NULL, NULL, g_no_page),
                         "TransferVideoFrame bad border raises Win11 AV");

                hr = ((fn_GetStatistics)(*(void ***)me_ex)[46])(me_ex, 0, g_ro_page);
                CHECK(hr == E_POINTER, "GetStatistics unwritable out -> E_POINTER (got 0x%lx)", (unsigned long)hr);
                hr = ((fn_GetResChar)(*(void ***)me_ex)[52])(me_ex, (DWORD *)g_ro_page);
                CHECK(FAILED(hr), "GetResourceCharacteristics bad out failed cleanly (hr=0x%lx)", (unsigned long)hr);

                /* Drop extra ref so me_ex holds the SOLE reference, then TransferVideoFrame drops it inside QI */
                com_rel(me);
                me = NULL;
                DropSurf drop_s = { g_dsrf_vtbl, 1, me_ex, 0 };
                hr = ((fn_TransferVideoFrame)(*(void ***)me_ex)[43])(me_ex, &drop_s, NULL, NULL, NULL);
                CHECK(drop_s.dropped == 1 && hr == E_NOINTERFACE, "TransferVideoFrame survived last-ref drop (hr=0x%lx)", (unsigned long)hr);
            }
            if (me) {
                ((fn_Shutdown)(*(void ***)me)[42])(me);
                com_rel(me);
            }
        }
        com_rel(attrs);
    }
    com_rel(fac);
}

/* =========================================================================
 * 3. SetupDiGetClassImageIndex (devenum.cpp P1 lock-held raw write)
 * ========================================================================= */
typedef struct {
    DWORD cbSize;
    void *ImageList;
    ULONG_PTR Reserved;
} SP_CLASSIMAGELIST_DATA_T;

static volatile LONG g_cil_stop = 0;
static DWORD WINAPI cil_flip_thread(LPVOID p)
{
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_cil_stop, 0, 0)) {
        VirtualProtect(p, 4096, PAGE_READONLY, &old);
        VirtualProtect(p, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_setupdi_class_image_index(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary(setupapi.dll)");
    if (!sa) return;
    typedef BOOL (WINAPI *fn_GetList)(SP_CLASSIMAGELIST_DATA_T *);
    typedef BOOL (WINAPI *fn_GetIdx)(SP_CLASSIMAGELIST_DATA_T *, const GUID *, INT *);
    typedef BOOL (WINAPI *fn_Destroy)(SP_CLASSIMAGELIST_DATA_T *);
    fn_GetList pGetList = (fn_GetList)GetProcAddress(sa, "SetupDiGetClassImageList");
    fn_GetIdx  pGetIdx  = (fn_GetIdx)GetProcAddress(sa, "SetupDiGetClassImageIndex");
    fn_Destroy pDestroy = (fn_Destroy)GetProcAddress(sa, "SetupDiDestroyClassImageList");
    CHECK(pGetList && pGetIdx && pDestroy, "SetupDi*ClassImage* exports");
    if (!pGetList || !pGetIdx || !pDestroy) return;

    SP_CLASSIMAGELIST_DATA_T d;
    memset(&d, 0, sizeof d);
    d.cbSize = sizeof d;
    CHECK(pGetList(&d), "SetupDiGetClassImageList");

    GUID g = { 0x4D36E968, 0xE325, 0x11CE, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } }; /* Display */
    BOOL ok = pGetIdx(&d, &g, (INT *)g_ro_page);
    CHECK(!ok, "SetupDiGetClassImageIndex RO out fails cleanly");
    ok = pGetIdx(&d, (const GUID *)g_no_page, (INT *)g_ro_page);
    CHECK(!ok, "SetupDiGetClassImageIndex bad cls fails cleanly");

    /* Flip PAGE_READONLY/PAGE_READWRITE concurrently to prove cil_lock never deadlocks on fault */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        InterlockedExchange(&g_cil_stop, 0);
        HANDLE th = CreateThread(NULL, 0, cil_flip_thread, race_page, 0, NULL);
        for (int i = 0; i < 400; i++)
            (void)pGetIdx(&d, &g, (INT *)race_page);
        InterlockedExchange(&g_cil_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    /* cil_lock must still be unlocked and usable */
    INT idx = -1;
    ok = pGetIdx(&d, &g, &idx);
    CHECK(ok && idx > 0, "SetupDiGetClassImageIndex still works after RO/race (ok=%d idx=%d)", ok, idx);
    CHECK(pDestroy(&d), "SetupDiDestroyClassImageList");
}

/* =========================================================================
 * 4. mfplat.cpp P1 EndGetEvent SEH unwind + P2 bad pointers
 * ========================================================================= */
#define EXC_H31_UNWIND 0xE031BB01u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static LONG CALLBACK h31_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H31_UNWIND)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

typedef struct { void **vtbl; LONG refs; } UnwindObj;
static HRESULT WINAPI uo_qi(void *s, REFIID r, void **o)
{
    (void)s; (void)r; (void)o;
    RaiseException(EXC_H31_UNWIND, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI uo_ar(void *s) { return (ULONG)InterlockedIncrement(&((UnwindObj *)s)->refs); }
static ULONG WINAPI uo_rl(void *s) { return (ULONG)InterlockedDecrement(&((UnwindObj *)s)->refs); }
static void *g_uo_vtbl[3] = { (void *)uo_qi, (void *)uo_ar, (void *)uo_rl };

typedef struct { void **vtbl; LONG refs; UnwindObj *obj; } FakeAR;
static HRESULT WINAPI far_qi(void *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&((FakeAR *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI far_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeAR *)s)->refs); }
static ULONG WINAPI far_rl(void *s) { return (ULONG)InterlockedDecrement(&((FakeAR *)s)->refs); }
static HRESULT WINAPI far_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI far_getobj(void *s, void **out)
{
    FakeAR *f = (FakeAR *)s;
    InterlockedIncrement(&f->obj->refs);
    *out = f->obj;
    return S_OK;
}
static void *g_far_vtbl[8] = {
    (void *)far_qi, (void *)far_ar, (void *)far_rl,
    (void *)far_stub, /* GetState */
    (void *)far_stub, /* GetStatus */
    (void *)far_stub, /* SetStatus */
    (void *)far_getobj, /* GetObject */
    (void *)far_stub  /* GetStateNoAddRef */
};

static void test_mfplat_and_mft(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    if (!mfp) return;
    typedef HRESULT (WINAPI *fn_MFCreateEventQueue)(void **);
    typedef HRESULT (WINAPI *fn_EndGetEvent)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_MFCreateSample)(void **);
    typedef HRESULT (WINAPI *fn_GetTotalLength)(void *, DWORD *);
    typedef HRESULT (WINAPI *fn_MFGetTimerPeriodicity)(DWORD *);
    typedef HRESULT (WINAPI *fn_MFCreatePathFromURL)(const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_MFTEnumEx)(GUID, UINT32, const void *, const void *, void ***, UINT32 *);
    typedef HRESULT (WINAPI *fn_MFTEnum2)(GUID, UINT32, const void *, const void *, void *, void ***, UINT32 *);
    typedef HRESULT (WINAPI *fn_MFTEnum)(GUID, UINT32, const void *, const void *, void *, GUID **, UINT32 *);
    typedef HRESULT (WINAPI *fn_MFTGetInfo)(GUID, WCHAR **, void **, UINT32 *, void **, UINT32 *, void **);

    fn_MFCreateEventQueue pCreateQ = (fn_MFCreateEventQueue)GetProcAddress(mfp, "MFCreateEventQueue");
    fn_MFCreateSample pCreateS = (fn_MFCreateSample)GetProcAddress(mfp, "MFCreateSample");
    fn_MFGetTimerPeriodicity pTimer = (fn_MFGetTimerPeriodicity)GetProcAddress(mfp, "MFGetTimerPeriodicity");
    fn_MFCreatePathFromURL pPathUrl = (fn_MFCreatePathFromURL)GetProcAddress(mfp, "MFCreatePathFromURL");
    fn_MFTEnumEx pEnumEx = (fn_MFTEnumEx)GetProcAddress(mfp, "MFTEnumEx");
    fn_MFTEnum2 pEnum2 = (fn_MFTEnum2)GetProcAddress(mfp, "MFTEnum2");
    fn_MFTEnum pEnum = (fn_MFTEnum)GetProcAddress(mfp, "MFTEnum");
    fn_MFTGetInfo pGetInfo = (fn_MFTGetInfo)GetProcAddress(mfp, "MFTGetInfo");

    /* EndGetEvent SEH unwind releases o cleanly */
    if (pCreateQ) {
        void *eq = NULL;
        CHECK(SUCCEEDED(pCreateQ(&eq)) && eq != NULL, "MFCreateEventQueue");
        if (eq) {
            UnwindObj uo = { g_uo_vtbl, 1 };
            FakeAR ar = { g_far_vtbl, 1, &uo };
            void *ev = NULL;
            PVOID vh = AddVectoredExceptionHandler(1, h31_veh);
            g_seh_tid = GetCurrentThreadId();
            int unwound = 0;
            if (setjmp(g_seh_jb) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                ((fn_EndGetEvent)(*(void ***)eq)[5])(eq, &ar, &ev);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                unwound = 1;
            }
            RemoveVectoredExceptionHandler(vh);
            CHECK(unwound == 1 && uo.refs == 1, "EndGetEvent SEH unwind released o (unwound=%d refs=%ld)", unwound, (long)uo.refs);
            com_rel(eq);
        }
    }

    if (pCreateS) {
        void *smp = NULL;
        CHECK(SUCCEEDED(pCreateS(&smp)) && smp != NULL, "MFCreateSample");
        if (smp) {
            /* IMFSample: GetTotalLength is slot 45 (3 + 30 IMFAttributes + 12 IMFSample? Check via offset:
             * Actually IMFAttributes has 30 methods (slots 3..32), IMFSample:
             * 33 GetSampleFlags, 34 SetSampleFlags, 35 GetSampleTime, 36 SetSampleTime,
             * 37 GetSampleDuration, 38 SetSampleDuration, 39 GetBufferCount, 40 GetBufferByIndex,
             * 41 ConvertToContiguousBuffer, 42 AddBuffer, 43 RemoveBufferByIndex, 44 RemoveAllBuffers,
             * 45 GetTotalLength */
            HRESULT hr = ((fn_GetTotalLength)(*(void ***)smp)[45])(smp, (DWORD *)g_ro_page);
            CHECK(FAILED(hr), "Sample::GetTotalLength RO out -> failed cleanly (hr=0x%lx)", (unsigned long)hr);
            com_rel(smp);
        }
    }
    if (pTimer) {
        HRESULT hr = pTimer((DWORD *)g_ro_page);
        CHECK(hr == E_POINTER, "MFGetTimerPeriodicity RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);
    }
    if (pPathUrl) {
        HRESULT hr = pPathUrl(L"file:///C:/test.mp4", (WCHAR **)g_ro_page);
        CHECK(hr == E_POINTER, "MFCreatePathFromURL RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);
    }

    GUID cat_vdec = { 0xD6C02D4B, 0x6833, 0x45B4, { 0x97, 0x1A, 0x05, 0xA4, 0xB0, 0x4B, 0xAB, 0x91 } };
    if (pEnumEx) {
        void **acts = NULL;
        UINT32 cnt = 0;
        CHECK(pEnumEx(cat_vdec, 0x3F, NULL, NULL, (void ***)g_ro_page, &cnt) == E_POINTER, "MFTEnumEx RO activates -> E_POINTER");
        CHECK(pEnumEx(cat_vdec, 0x3F, NULL, NULL, &acts, (UINT32 *)g_ro_page) == E_POINTER, "MFTEnumEx RO count -> E_POINTER");
        CHECK(pEnumEx(cat_vdec, 0x3F, g_no_page, NULL, &acts, &cnt) == E_POINTER, "MFTEnumEx unreadable in -> E_POINTER");
    }
    if (pEnum2) {
        UINT32 cnt = 0;
        CHECK(pEnum2(cat_vdec, 0x3F, NULL, NULL, NULL, (void ***)g_ro_page, &cnt) == E_POINTER, "MFTEnum2 RO activates -> E_POINTER");
    }
    if (pEnum) {
        GUID *clsids = NULL;
        UINT32 cnt = 0;
        CHECK(pEnum(cat_vdec, 1, NULL, NULL, NULL, (GUID **)g_ro_page, &cnt) == E_POINTER, "MFTEnum RO clsids -> E_POINTER");
        CHECK(pEnum(cat_vdec, 1, g_no_page, NULL, NULL, &clsids, &cnt) == E_POINTER, "MFTEnum unreadable in -> E_POINTER");
        if (SUCCEEDED(pEnum(cat_vdec, 1, NULL, NULL, NULL, &clsids, &cnt)) && cnt > 0 && clsids) {
            if (pGetInfo) {
                CHECK(pGetInfo(clsids[0], (WCHAR **)g_ro_page, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "MFTGetInfo RO name -> E_POINTER");
                CHECK(pGetInfo(clsids[0], NULL, NULL, (UINT32 *)g_ro_page, NULL, NULL, NULL) == E_POINTER, "MFTGetInfo RO nin -> E_POINTER");
                CHECK(pGetInfo(clsids[0], NULL, NULL, NULL, NULL, NULL, (void **)g_ro_page) == E_POINTER, "MFTGetInfo RO attrs -> E_POINTER");
            }
            CoTaskMemFree(clsids);
        }
    }
}

/* =========================================================================
 * 5. DirectInput8 / DevShellT / DeviceT QueryInterface bad riid / out & rollback
 * ========================================================================= */
static const GUID kIID_IDirectInput8W        = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kCLSID_DirectInputDevice8  = { 0x25E609E5, 0xB259, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kIID_IDirectInputDevice8A  = { 0x54D41080, 0xDC15, 0x4833, { 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79 } };
static const GUID kIID_IDirectInputDevice8W  = { 0x54D41081, 0xDC15, 0x4833, { 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79 } };
static const GUID kGUID_SysKeyboard          = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

static void test_dinput(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    if (!di) return;
    typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, REFIID, void **, void *);
    typedef HRESULT (WINAPI *fn_CreateDevice)(void *, const GUID *, void **, void *);
    fn_DI8Create pCreate = (fn_DI8Create)GetProcAddress(di, "DirectInput8Create");
    if (!pCreate) return;
    void *obj = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), 0x0800, &kIID_IDirectInput8W, &obj, NULL);
    CHECK(SUCCEEDED(hr) && obj != NULL, "DirectInput8Create hr=0x%lx", (unsigned long)hr);
    if (obj) {
        void *o2 = NULL;
        hr = ((fn_QI)(*(void ***)obj)[0])(obj, (REFIID)g_no_page, &o2);
        CHECK(hr == E_POINTER, "DInput::QI unreadable riid -> E_POINTER (got 0x%lx)", (unsigned long)hr);
        hr = ((fn_QI)(*(void ***)obj)[0])(obj, &IID_IUnknown, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "DInput::QI RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);

        /* DeviceT<WCHAR>::QueryInterface bad riid + RO out + refcount balance */
        void *dev = NULL;
        hr = ((fn_CreateDevice)(*(void ***)obj)[3])(obj, &kGUID_SysKeyboard, &dev, NULL);
        CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice(SysKeyboard) hr=0x%lx", (unsigned long)hr);
        if (dev) {
            o2 = (void *)(uintptr_t)0x1;
            hr = ((fn_QI)(*(void ***)dev)[0])(dev, (REFIID)g_no_page, &o2);
            CHECK(hr == E_POINTER && o2 == NULL, "DeviceT::QI unreadable riid -> E_POINTER + zero out (hr=0x%lx)", (unsigned long)hr);
            hr = ((fn_QI)(*(void ***)dev)[0])(dev, &IID_IUnknown, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "DeviceT::QI RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);
            CHECK(com_rel(dev) == 0, "DeviceT refcount balanced");
        }
        com_rel(obj);
    }

    /* DevShellT<WCHAR> & DevShellT<char> QueryInterface probes + concurrent tt_poke rollback */
    void *shell = NULL;
    hr = CoCreateInstance(&kCLSID_DirectInputDevice8, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectInputDevice8W, &shell);
    CHECK(SUCCEEDED(hr) && shell != NULL, "CoCreateInstance(CLSID_DirectInputDevice8) hr=0x%lx", (unsigned long)hr);
    if (shell) {
        void *o2 = (void *)(uintptr_t)0x1;
        hr = ((fn_QI)(*(void ***)shell)[0])(shell, (REFIID)g_no_page, &o2);
        CHECK(hr == E_POINTER && o2 == NULL, "DevShellT<W>::QI unreadable riid -> E_POINTER + zero out (hr=0x%lx)", (unsigned long)hr);
        hr = ((fn_QI)(*(void ***)shell)[0])(shell, &IID_IUnknown, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "DevShellT<W>::QI RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);

        void *shell_a = NULL;
        hr = ((fn_QI)(*(void ***)shell)[0])(shell, &kIID_IDirectInputDevice8A, &shell_a);
        CHECK(SUCCEEDED(hr) && shell_a != NULL, "DevShellT<W>::QI(Device8A) hr=0x%lx", (unsigned long)hr);
        if (shell_a) {
            void *o3 = (void *)(uintptr_t)0x1;
            hr = ((fn_QI)(*(void ***)shell_a)[0])(shell_a, (REFIID)g_no_page, &o3);
            CHECK(hr == E_POINTER && o3 == NULL, "DevShellT<A>::QI unreadable riid -> E_POINTER + zero out (hr=0x%lx)", (unsigned long)hr);
            hr = ((fn_QI)(*(void ***)shell_a)[0])(shell_a, &IID_IUnknown, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "DevShellT<A>::QI RO out -> E_POINTER (got 0x%lx)", (unsigned long)hr);
            com_rel(shell_a);
        }

        /* Race PAGE_READWRITE <-> PAGE_READONLY to exercise final tt_poke Release() rollback */
        void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(race_page != NULL, "VirtualAlloc DevShell race_page");
        if (race_page) {
            InterlockedExchange(&g_cil_stop, 0);
            HANDLE th = CreateThread(NULL, 0, cil_flip_thread, race_page, 0, NULL);
            for (int i = 0; i < 500; i++) {
                hr = ((fn_QI)(*(void ***)shell)[0])(shell, &kIID_IDirectInputDevice8A, (void **)race_page);
                if (SUCCEEDED(hr)) {
                    void *got = *(void *volatile *)race_page;
                    CHECK(got != NULL, "DevShellT race QI S_OK produced non-NULL");
                    if (got) com_rel(got);
                } else {
                    CHECK(hr == E_POINTER, "DevShellT race QI failure is E_POINTER (got 0x%lx)", (unsigned long)hr);
                }
            }
            InterlockedExchange(&g_cil_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(race_page, 0, MEM_RELEASE);
        }
        ULONG rem = com_rel(shell);
        CHECK(rem == 0, "DevShellT refcount balanced after tt_poke rollback race (rem=%lu)", (unsigned long)rem);
    }
}

/* =========================================================================
 * 6. WinMM MIDI / MSACM / QWAVE handle writeback rollback
 * ========================================================================= */
static void test_handle_rollbacks(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    if (wm) {
        typedef MMRESULT (WINAPI *fn_midiOutOpen)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *fn_midiInOpen)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *fn_midiStreamOpen)(HANDLE *, UINT *, DWORD, DWORD_PTR, DWORD_PTR, DWORD);
        fn_midiOutOpen pOut = (fn_midiOutOpen)GetProcAddress(wm, "midiOutOpen");
        fn_midiInOpen pIn = (fn_midiInOpen)GetProcAddress(wm, "midiInOpen");
        fn_midiStreamOpen pSt = (fn_midiStreamOpen)GetProcAddress(wm, "midiStreamOpen");
        if (pOut) CHECK(pOut((HANDLE *)g_ro_page, MIDI_MAPPER, 0, 0, 0) == MMSYSERR_INVALPARAM, "midiOutOpen RO out");
        if (pIn) CHECK(pIn((HANDLE *)g_ro_page, 0, 0, 0, 0) == MMSYSERR_INVALPARAM, "midiInOpen RO out");
        if (pSt) {
            typedef MMRESULT (WINAPI *fn_midiStreamClose)(HANDLE);
            fn_midiStreamClose pStClose = (fn_midiStreamClose)GetProcAddress(wm, "midiStreamClose");
            UINT dev = MIDI_MAPPER;
            CHECK(pSt((HANDLE *)g_ro_page, &dev, 1, 0, 0, 0) == MMSYSERR_INVALPARAM, "midiStreamOpen RO out");
            /* Concurrent RW<->RO race to exercise open_handle post-Stream tt_poke rollback */
            void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (race_page && pStClose) {
                InterlockedExchange(&g_cil_stop, 0);
                HANDLE th = CreateThread(NULL, 0, cil_flip_thread, race_page, 0, NULL);
                for (int i = 0; i < 25; i++) {
                    UINT d = MIDI_MAPPER;
                    MMRESULT mr = pSt((HANDLE *)race_page, &d, 1, 0, 0, 0);
                    if (mr == MMSYSERR_NOERROR) {
                        HANDLE h = *(HANDLE volatile *)race_page;
                        if (h) pStClose(h);
                    } else {
                        CHECK(mr == MMSYSERR_INVALPARAM, "midiStreamOpen race err=%u", (unsigned)mr);
                    }
                }
                InterlockedExchange(&g_cil_stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                VirtualFree(race_page, 0, MEM_RELEASE);
            }
        }
    }
    HMODULE acm = LoadLibraryA("msacm32.dll");
    if (acm) {
        typedef MMRESULT (WINAPI *fn_acmStreamOpen)(HANDLE *, HANDLE, void *, void *, void *, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *fn_acmDriverOpen)(HANDLE *, HANDLE, DWORD);
        fn_acmStreamOpen pSO = (fn_acmStreamOpen)GetProcAddress(acm, "acmStreamOpen");
        fn_acmDriverOpen pDO = (fn_acmDriverOpen)GetProcAddress(acm, "acmDriverOpen");
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 44100;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 2;
        wf.nAvgBytesPerSec = 88200;
        if (pSO) CHECK(pSO((HANDLE *)g_ro_page, NULL, &wf, &wf, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM, "acmStreamOpen RO phas");
        if (pDO) CHECK(pDO((HANDLE *)g_ro_page, NULL, 0) == MMSYSERR_INVALPARAM, "acmDriverOpen RO phad");
    }
    HMODULE qw = LoadLibraryA("qwave.dll");
    if (qw) {
        typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VER;
        typedef BOOL (WINAPI *fn_QOSCreate)(QOS_VER *, HANDLE *);
        typedef BOOL (WINAPI *fn_QOSClose)(HANDLE);
        fn_QOSCreate pQC = (fn_QOSCreate)GetProcAddress(qw, "QOSCreateHandle");
        fn_QOSClose pQX = (fn_QOSClose)GetProcAddress(qw, "QOSCloseHandle");
        if (pQC && pQX) {
            QOS_VER v = { 1, 0 };
            CHECK(!pQC(&v, (HANDLE *)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "QOSCreateHandle RO out");
            CHECK(!pQC((QOS_VER *)g_no_page, (HANDLE *)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "QOSCreateHandle bad ver");
            HANDLE h = NULL;
            CHECK(pQC(&v, &h) && h != NULL, "QOSCreateHandle valid");
            if (h) CHECK(pQX(h), "QOSCloseHandle");
        }
    }
}

/* =========================================================================
 * 7. avicap32.cpp WM_CAP_SET_VIDEOFORMAT >64 KiB cap removed
 * ========================================================================= */
static void test_avicap(void)
{
    HMODULE avi = LoadLibraryA("avicap32.dll");
    if (!avi) return;
    typedef HWND (WINAPI *fn_capCreateW)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    fn_capCreateW pCreate = (fn_capCreateW)GetProcAddress(avi, "capCreateCaptureWindowW");
    if (!pCreate) return;
    HWND hw = pCreate(L"h31cap", 0, 0, 0, 64, 64, NULL, 0);
    CHECK(hw != NULL, "capCreateCaptureWindowW");
    if (!hw) return;

    const size_t big_sz = 70000;
    BYTE *buf = (BYTE *)calloc(1, big_sz);
    CHECK(buf != NULL, "alloc 70KB BITMAPINFO");
    if (buf) {
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)buf;
        bih->biSize = sizeof(BITMAPINFOHEADER);
        bih->biWidth = 320;
        bih->biHeight = 240;
        bih->biPlanes = 1;
        bih->biBitCount = 24;
        /* WM_CAP_SET_VIDEOFORMAT = WM_USER + 45 = 0x42D, WM_CAP_GET_VIDEOFORMAT = WM_USER + 44 = 0x42C */
        LRESULT ok = SendMessageW(hw, WM_USER + 45, (WPARAM)big_sz, (LPARAM)buf);
        CHECK(ok == TRUE, "WM_CAP_SET_VIDEOFORMAT accepts 70KB (>64KB cap removed, ok=%ld)", (long)ok);
        LRESULT got = SendMessageW(hw, WM_USER + 44, 0, 0);
        CHECK((size_t)got == big_sz, "WM_CAP_GET_VIDEOFORMAT reports 70KB (got=%ld)", (long)got);
        LRESULT bad = SendMessageW(hw, WM_USER + 45, (WPARAM)sizeof(BITMAPINFOHEADER), (LPARAM)g_no_page);
        CHECK(bad == FALSE, "WM_CAP_SET_VIDEOFORMAT unreadable lp -> FALSE");
        /* biSize > wp rejected; biSize == wp accepted; x64 WPARAM > 4GiB not truncated to DWORD */
        bih->biSize = (DWORD)(sizeof(BITMAPINFOHEADER) + 32);
        CHECK(SendMessageW(hw, WM_USER + 45, (WPARAM)(sizeof(BITMAPINFOHEADER) + 16), (LPARAM)buf) == FALSE,
              "WM_CAP_SET_VIDEOFORMAT biSize > wp -> FALSE");
        bih->biSize = (DWORD)(sizeof(BITMAPINFOHEADER) + 16);
        CHECK(SendMessageW(hw, WM_USER + 45, (WPARAM)(sizeof(BITMAPINFOHEADER) + 16), (LPARAM)buf) == TRUE,
              "WM_CAP_SET_VIDEOFORMAT biSize == wp -> TRUE");
        CHECK((size_t)SendMessageW(hw, WM_USER + 44, 0, 0) == sizeof(BITMAPINFOHEADER) + 16,
              "WM_CAP_GET_VIDEOFORMAT matches biSize == wp");
#if defined(_WIN64)
        bih->biSize = sizeof(BITMAPINFOHEADER);
        CHECK(SendMessageW(hw, WM_USER + 45, ((WPARAM)1 << 32) + sizeof(BITMAPINFOHEADER), (LPARAM)buf) == FALSE,
              "WM_CAP_SET_VIDEOFORMAT x64 WPARAM > 4GiB -> FALSE");
#endif
        free(buf);
    }
    DestroyWindow(hw);
}

/* =========================================================================
 * 8. _searchenv_s / _wsearchenv_s & tmpfile with >260-char paths
 * ========================================================================= */
static void test_crt_long_paths(void)
{
    WCHAR tmp_base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_base);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;

    /* Build a nested directory path >270 chars long */
    WCHAR dirs[6][512];
    WCHAR cur[512];
    wcscpy(cur, tmp_base);
    if (cur[wcslen(cur) - 1] == L'\\') cur[wcslen(cur) - 1] = 0;

    int depth = 0;
    WCHAR seg[64];
    for (int i = 0; i < 6 && wcslen(cur) < 275; i++) {
        swprintf(seg, 64, L"\\h31_long_dir_segment_%lu_%d_abcdefghijklmnopqrstuvwxyz", (unsigned long)GetCurrentProcessId(), i);
        wcscat(cur, seg);
        wcscpy(dirs[depth], cur);
        if (CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
            depth++;
        } else {
            break;
        }
    }
    size_t dir_len = wcslen(cur);
    CHECK(dir_len > 265, "created >265-char directory (len=%u)", (unsigned)dir_len);
    if (dir_len <= 265) goto cleanup;

    WCHAR fpath[512];
    swprintf(fpath, 512, L"%ls\\needle.txt", cur);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW inside >265-char dir (err=%lu)", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "ok", 2, &wr, NULL);
        CloseHandle(hf);

        /* Test _wsearchenv_s and _searchenv_s */
        CHECK(SetEnvironmentVariableW(L"TT_H31_LONGPATH", cur), "SetEnvironmentVariableW(TT_H31_LONGPATH)");
        HMODULE crt = LoadLibraryA("msvcrt.dll");
        if (crt) {
            typedef int (__cdecl *fn_wsearchenv_s)(const WCHAR *, const WCHAR *, WCHAR *, size_t);
            typedef int (__cdecl *fn_searchenv_s)(const char *, const char *, char *, size_t);
            typedef int (__cdecl *fn_putenv)(const char *);
            fn_wsearchenv_s pw = (fn_wsearchenv_s)GetProcAddress(crt, "_wsearchenv_s");
            fn_searchenv_s pa = (fn_searchenv_s)GetProcAddress(crt, "_searchenv_s");
            fn_putenv pput = (fn_putenv)GetProcAddress(crt, "_putenv");
            if (pw) {
                WCHAR wout[512] = {0};
                int r = pw(L"needle.txt", L"TT_H31_LONGPATH", wout, 512);
                CHECK(r == 0 && wcslen(wout) > 265 && wcsstr(wout, L"needle.txt") != NULL,
                      "_wsearchenv_s found >265-char path (r=%d len=%u)", r, (unsigned)wcslen(wout));
            }
            if (pa && pput) {
                char env_entry[600];
                char narrow_dir[512] = {0};
                WideCharToMultiByte(CP_ACP, 0, cur, -1, narrow_dir, sizeof narrow_dir, NULL, NULL);
                snprintf(env_entry, sizeof env_entry, "TT_H31_LONGPATH=%s", narrow_dir);
                pput(env_entry);
                char aout[512] = {0};
                int r = pa("needle.txt", "TT_H31_LONGPATH", aout, 512);
                CHECK(r == 0 && strlen(aout) > 265 && strstr(aout, "needle.txt") != NULL,
                      "_searchenv_s found >265-char path (r=%d len=%u)", r, (unsigned)strlen(aout));
                pput("TT_H31_LONGPATH=");
            }
        }
        SetEnvironmentVariableW(L"TT_H31_LONGPATH", NULL);
        DeleteFileW(fpath);
    }

    /* Test tmpfile() with TEMP/TMP pointing to >265-char directory + KeepErrno preservation */
    WCHAR old_tmp[512] = {0}, old_temp[512] = {0};
    DWORD l1 = GetEnvironmentVariableW(L"TMP", old_tmp, 512);
    DWORD l2 = GetEnvironmentVariableW(L"TEMP", old_temp, 512);
    SetEnvironmentVariableW(L"TMP", cur);
    SetEnvironmentVariableW(L"TEMP", cur);
    errno = EINVAL;
    FILE *tf = tmpfile();
    CHECK(tf != NULL, "tmpfile() succeeds with >265-char TEMP dir");
    CHECK(errno == EINVAL, "tmpfile() KeepErrno preserves errno on success (got %d)", errno);
    if (tf) {
        char buf[16] = {0};
        CHECK(fwrite("h31", 1, 3, tf) == 3, "tmpfile fwrite");
        rewind(tf);
        CHECK(fread(buf, 1, 3, tf) == 3 && memcmp(buf, "h31", 3) == 0, "tmpfile fread");
        fclose(tf);
    }
    SetEnvironmentVariableW(L"TMP", L"Z:\\nonexistent_titania_h31_dir_1440");
    SetEnvironmentVariableW(L"TEMP", L"Z:\\nonexistent_titania_h31_dir_1440");
    errno = 0;
    FILE *tf_bad = tmpfile();
    CHECK(tf_bad == NULL && errno == ENOENT, "tmpfile() bad TEMP dir fails with ENOENT (ptr=%p errno=%d)", (void *)tf_bad, errno);
    if (tf_bad) fclose(tf_bad);
    SetEnvironmentVariableW(L"TMP", l1 ? old_tmp : NULL);
    SetEnvironmentVariableW(L"TEMP", l2 ? old_temp : NULL);

cleanup:
    for (int i = depth - 1; i >= 0; i--)
        RemoveDirectoryW(dirs[i]);
}

/* =========================================================================
 * 9. p3_nobuiltin_b.cpp slbcsp CPGenKey / CPGetUserKey / CPDeriveKey
 * ========================================================================= */
static void test_slbcsp_derive_key(void)
{
    HMODULE csp = LoadLibraryA("slbcsp.dll");
    CHECK(csp != NULL, "LoadLibrary(slbcsp.dll)");
    if (!csp) return;
    typedef BOOL (WINAPI *fn_Acq)(ULONG_PTR *, const char *, DWORD, void *);
    typedef BOOL (WINAPI *fn_Rel)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *fn_GenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_GetUserKey)(ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_HashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_DeriveKey)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_DestroyKey)(ULONG_PTR, ULONG_PTR);
    typedef BOOL (WINAPI *fn_DestroyHash)(ULONG_PTR, ULONG_PTR);

    fn_Acq pAcq = (fn_Acq)GetProcAddress(csp, "CPAcquireContext");
    fn_Rel pRel = (fn_Rel)GetProcAddress(csp, "CPReleaseContext");
    fn_GenKey pGen = (fn_GenKey)GetProcAddress(csp, "CPGenKey");
    fn_GetUserKey pGetUK = (fn_GetUserKey)GetProcAddress(csp, "CPGetUserKey");
    fn_CreateHash pCH = (fn_CreateHash)GetProcAddress(csp, "CPCreateHash");
    fn_HashData pHD = (fn_HashData)GetProcAddress(csp, "CPHashData");
    fn_DeriveKey pDK = (fn_DeriveKey)GetProcAddress(csp, "CPDeriveKey");
    fn_DestroyKey pDesK = (fn_DestroyKey)GetProcAddress(csp, "CPDestroyKey");
    fn_DestroyHash pDesH = (fn_DestroyHash)GetProcAddress(csp, "CPDestroyHash");
    CHECK(pAcq && pRel && pGen && pGetUK && pCH && pHD && pDK && pDesK && pDesH, "slbcsp CP* exports");
    if (!pAcq || !pRel || !pGen || !pGetUK || !pCH || !pHD || !pDK || !pDesK || !pDesH) return;

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL) && prov != 0, "CPAcquireContext");
    if (!prov) return;

    /* Bad RO output pointer rollback for CPGenKey, CPGetUserKey, CPDeriveKey */
    CHECK(!pGen(prov, 0x6801 /* CALG_RC4 */, 0, (ULONG_PTR *)g_ro_page), "CPGenKey sym RO out fails");
    ULONG_PTR kex = 0;
    CHECK(pGen(prov, 1 /* AT_KEYEXCHANGE */, (512u << 16), &kex) && kex != 0, "CPGenKey RSA 512");
    if (kex) {
        CHECK(!pGetUK(prov, 1 /* AT_KEYEXCHANGE */, (ULONG_PTR *)g_ro_page), "CPGetUserKey RO out fails");
        ULONG_PTR uk = 0;
        CHECK(pGetUK(prov, 1 /* AT_KEYEXCHANGE */, &uk) && uk != 0, "CPGetUserKey valid");
        if (uk) pDesK(prov, uk);
        pDesK(prov, kex);
    }

    /* CPDeriveKey with MD5 (16 bytes) -> 3DES (24 bytes) exercises XOR-0x36/0x5C + OPENSSL_cleanse path */
    ULONG_PTR hash = 0;
    CHECK(pCH(prov, 0x8003 /* CALG_MD5 */, 0, 0, &hash) && hash != 0, "CPCreateHash MD5");
    if (hash) {
        const BYTE msg[] = "titania-h31-derive-key";
        CHECK(pHD(prov, hash, msg, sizeof(msg) - 1, 0), "CPHashData");
        CHECK(!pDK(prov, 0x6603 /* CALG_3DES */, hash, 0, (ULONG_PTR *)g_ro_page), "CPDeriveKey RO out fails");
        ULONG_PTR dk = 0;
        CHECK(pDK(prov, 0x6603 /* CALG_3DES */, hash, 0, &dk) && dk != 0, "CPDeriveKey 3DES from MD5");
        if (dk) pDesK(prov, dk);
        pDesH(prov, hash);
    }

    CHECK(pRel(prov, 0), "CPReleaseContext");
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_no_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_no_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_no_page) return 1;

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx");

    test_quartz_filtergraph();
    test_mfengine();
    test_setupdi_class_image_index();
    test_mfplat_and_mft();
    test_dinput();
    test_handle_rollbacks();
    test_avicap();
    test_crt_long_paths();
    test_slbcsp_derive_key();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_no_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H31_QUARTZ_MFE_CRT_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H31_QUARTZ_MFE_CRT_1440 OK (%d checks)\n", g_checks);
    return 0;
}
