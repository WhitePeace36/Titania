/*
 * Regression test for Hunt 67 P1 H67-DLK-04:
 *   Chained-SEH destroy(void *) across net-new COM classes releasing arbitrary
 *   guest COM pointers during teardown. Exercises SEH/longjmp unwinding inside
 *   guest IUnknown::Release() (and IDirectMusicSynthSink::Init(NULL)) across
 *   representative classes from:
 *     - dmusic.cpp (DirectMusicGraphObj, DirectMusicSynthObj, DirectMusicLoaderObj)
 *     - xmllite.cpp (XmlReaderInputObj, XmlWriterOutputObj)
 *     - p3_com_sat.cpp (RoPropertySetImpl)
 *     - winrt_classes_ext.cpp (MediaTranscoderImpl)
 *     - mf_ext.cpp (StagingSurfaceWrapperObj, ReusableByteStream)
 *     - p2_web_script_classes.cpp (ActiveScriptEngineObj)
 *     - dxva2.cpp (DeviceManager9)
 *   Verifies every remaining guest COM reference is still drained without leak.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define EXC_H67_SEH 0xE0670004u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h67_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H67_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Generic guest COM mock with configurable SEH raise in Release/slot3 ---- */
typedef struct GuestMock GuestMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestMock *self, REFIID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(GuestMock *self);
    ULONG   (WINAPI *Release)(GuestMock *self);
    HRESULT (WINAPI *Slot3)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot4)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot5)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot6)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot7)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot8)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot9)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot10)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot11)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot12)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot13)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot14)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot15)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot16)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
    HRESULT (WINAPI *Slot17)(GuestMock *self, void *a1, void *a2, void *a3, void *a4);
} GuestMockVtbl;

struct GuestMock {
    const GuestMockVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
    int raise_on_release;       /* raise SEH on Release() when refs hits raise_at_release_count (0 = every) */
    int raise_release_nth;      /* 1-based Release call number that raises, 0 = raise on first Release() */
    int raise_on_slot3_null;    /* raise SEH when Slot3(NULL) is called */
    int slot3_null_calls;
    int raise_on_state_closed;  /* for IActiveScriptSite::OnStateChange(4) */
    int state_closed_calls;
    const GUID *accept_iid;
    GuestMock *item_unk;        /* for IActiveScriptSite::GetItemInfo */
    GuestMock *item_unk_b;      /* second named item ("hostB") */
    GuestMock *item_unk_trig;   /* third named item ("hostTrig") */
    int raise_on_invoke;        /* for IDispatch::Invoke during VBScript Class_Terminate */
    int invoke_calls;
    GUID obj_guid;              /* for IDirectMusicObject::GetDescriptor */
};

static HRESULT WINAPI mock_qi(GuestMock *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!riid) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || (self->accept_iid && IsEqualGUID(riid, self->accept_iid))) {
        InterlockedIncrement(&self->refs);
        InterlockedIncrement(&self->addrefs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_addref(GuestMock *self)
{
    InterlockedIncrement(&self->addrefs);
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI mock_release(GuestMock *self)
{
    LONG rel_n = InterlockedIncrement(&self->releases);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->raise_on_release && (self->raise_release_nth == 0 || rel_n == self->raise_release_nth)) {
        self->raise_on_release = 0;
        RaiseException(EXC_H67_SEH, 0, 0, NULL);
    }
    return (ULONG)(r < 0 ? 0 : r);
}

static HRESULT WINAPI mock_slot3(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a3; (void)a4;
    if (!a1 && self->raise_on_slot3_null) {
        self->slot3_null_calls++;
        self->raise_on_slot3_null = 0;
        RaiseException(EXC_H67_SEH, 0, 0, NULL);
    }
    return S_OK;
}

static HRESULT WINAPI mock_stub(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    (void)self; (void)a1; (void)a2; (void)a3; (void)a4;
    return S_OK;
}

static const GuestMockVtbl g_mock_vtbl = {
    mock_qi, mock_addref, mock_release,
    mock_slot3, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub, mock_stub
};

static void mock_init(GuestMock *m, const GuestMockVtbl *vtbl, const GUID *accept_iid)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = vtbl ? vtbl : &g_mock_vtbl;
    m->refs = 1;
    m->accept_iid = accept_iid;
}

/* ============================================================================
 * 1. dmusic.cpp: DirectMusicGraphObj, DirectMusicSynthObj, DirectMusicLoaderObj
 * ============================================================================ */
static const GUID CLSID_DMGraph_t  = { 0xd2ac2884, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID IID_IDMGraph_t   = { 0x2befc277, 0x5497, 0x11d2, { 0xbc,0xcb,0x00,0xa0,0xc9,0x22,0xe6,0xeb } };
static const GUID CLSID_DMSynth_t     = { 0x58c2b4d0, 0x46e7, 0x11d1, { 0x89,0xac,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID IID_IDMSynth8_t     = { 0x53cab625, 0x2711, 0x4c9f, { 0x9d,0xe7,0x1b,0x7f,0x92,0x5f,0x6f,0xc8 } };
static const GUID CLSID_DMSynthSink_t = { 0xaec17ce3, 0xa514, 0x11d1, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID IID_IDMSynthSink_t  = { 0x09823663, 0x5c85, 0x11d2, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID CLSID_DMLoader_t = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID IID_IDMLoader8_t = { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1,0x16,0x59,0x5a,0x7c,0xd5,0xde,0x8c } };
static const GUID CLSID_DMSeg_t    = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *StampPMsg)(void *, void *);
    HRESULT (WINAPI *InsertTool)(void *, void *, DWORD *, DWORD, LONG);
    HRESULT (WINAPI *GetTool)(void *, DWORD, void **);
    HRESULT (WINAPI *RemoveTool)(void *, void *);
} IDMGraphVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *Download)(void *, HANDLE *, void *, BOOL *);
    HRESULT (WINAPI *Unload)(void *, HANDLE, void *, HANDLE);
    HRESULT (WINAPI *PlayBuffer)(void *, int64_t, BYTE *, DWORD);
    HRESULT (WINAPI *GetRunningStats)(void *, void *);
    HRESULT (WINAPI *GetPortCaps)(void *, void *);
    HRESULT (WINAPI *SetMasterClock)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SetSynthSink)(void *, void *);
} IDMSynth8Vtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void *);
    HRESULT (WINAPI *SetMasterClock)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SampleToRefTime)(void *, int64_t, int64_t *);
    HRESULT (WINAPI *RefTimeToSample)(void *, int64_t, int64_t *);
    HRESULT (WINAPI *SetDirectSound)(void *, void *, void *);
} IDMSynthSinkVtbl_t;

typedef struct {
    DWORD dwSize;
    DWORD dwValidData;
    GUID  guidObject;
    GUID  guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS, dwVersionLS;
    WCHAR wszName[64];
    WCHAR wszCategory[64];
    WCHAR wszFileName[MAX_PATH];
    int64_t llMemLength;
    BYTE *pbMemData;
    void *pStream;
} DMUS_OBJDESC_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetObject)(void *, DMUS_OBJDESC_t *, REFIID, void **);
    HRESULT (WINAPI *SetObject)(void *, DMUS_OBJDESC_t *);
    HRESULT (WINAPI *SetSearchDirectory)(void *, REFGUID, WCHAR *, BOOL);
    HRESULT (WINAPI *ScanDirectory)(void *, REFGUID, WCHAR *, WCHAR *);
    HRESULT (WINAPI *CacheObject)(void *, void *);
} IDMLoader8Vtbl_t;

static HRESULT WINAPI dmobj_get_desc(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a3; (void)a4;
    DMUS_OBJDESC_t *d = (DMUS_OBJDESC_t *)a1;
    if (!d) return E_POINTER;
    d->dwSize = sizeof(*d);
    d->dwValidData = 0x1 | 0x2; /* DMUS_OBJ_OBJECT | DMUS_OBJ_CLASS */
    d->guidObject = self->obj_guid;
    d->guidClass = CLSID_DMSeg_t;
    return S_OK;
}

static const GuestMockVtbl g_dmobj_vtbl = {
    mock_qi, mock_addref, mock_release,
    dmobj_get_desc, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub, mock_stub
};

static void test_dmusic_chained_seh(void)
{
    HRESULT hr = S_OK;
#ifndef _WIN64
    /* 1a. DirectMusicGraphObj (dmime: 32-bit only on Windows 11) */
    void *graph = NULL;
    hr = CoCreateInstance(&CLSID_DMGraph_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMGraph_t, &graph);
    CHECK(SUCCEEDED(hr) && graph != NULL, "CoCreateInstance(DMGraph) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && graph) {
        IDMGraphVtbl_t *vt = *(IDMGraphVtbl_t **)graph;
        GuestMock t1, t2;
        mock_init(&t1, NULL, NULL);
        mock_init(&t2, NULL, NULL);
        CHECK(SUCCEEDED(vt->InsertTool(graph, &t1, NULL, 0, -1)), "InsertTool t1");
        CHECK(SUCCEEDED(vt->InsertTool(graph, &t2, NULL, 0, 1)), "InsertTool t2");
        t2.raise_on_release = 1; /* popped first from tools_.back() */
        int caught = 0;
        RUN_CATCH(caught, vt->Release(graph));
        CHECK(caught == 1, "DMGraph SEH unwind caught=%d", caught);
        CHECK(t2.releases == 1, "DMGraph t2.releases=%ld", (long)t2.releases);
        CHECK(t1.releases == 1 && t1.refs == 1, "DMGraph t1 drained releases=%ld refs=%ld", (long)t1.releases, (long)t1.refs);
    }
#endif

    /* 1a2. DirectMusicSynthSinkObj (dsbuf_ unwinds -> dsound_ AND master_clock_ both released) */
    void *ssink = NULL;
    hr = CoCreateInstance(&CLSID_DMSynthSink_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSynthSink_t, &ssink);
    CHECK(SUCCEEDED(hr) && ssink != NULL, "CoCreateInstance(DMSynthSink) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ssink) {
        IDMSynthSinkVtbl_t *vt = *(IDMSynthSinkVtbl_t **)ssink;
        GuestMock clk, ds, dsbuf;
        mock_init(&clk, NULL, NULL);
        mock_init(&ds, NULL, NULL);
        mock_init(&dsbuf, NULL, NULL);
        CHECK(SUCCEEDED(vt->SetMasterClock(ssink, &clk)), "SynthSink SetMasterClock");
        CHECK(SUCCEEDED(vt->SetDirectSound(ssink, &ds, &dsbuf)), "SynthSink SetDirectSound");
        dsbuf.raise_on_release = 1; /* detached first in DirectMusicSynthSinkObj::destroy */
        int caught = 0;
        RUN_CATCH(caught, vt->Release(ssink));
        CHECK(caught == 1, "DMSynthSink SEH unwind caught=%d", caught);
        CHECK(dsbuf.releases == 1 && dsbuf.refs == 1, "DMSynthSink dsbuf drained releases=%ld refs=%ld", (long)dsbuf.releases, (long)dsbuf.refs);
        CHECK(ds.releases == 1 && ds.refs == 1, "DMSynthSink dsound drained releases=%ld refs=%ld", (long)ds.releases, (long)ds.refs);
        CHECK(clk.releases == 1 && clk.refs == 1, "DMSynthSink clock drained releases=%ld refs=%ld", (long)clk.releases, (long)clk.refs);
    }

    /* 1b. DirectMusicSynthObj (sink->Init(NULL) unwinds -> sink AND master_clock_ both released) */
    void *synth = NULL;
    hr = CoCreateInstance(&CLSID_DMSynth_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSynth8_t, &synth);
    CHECK(SUCCEEDED(hr) && synth != NULL, "CoCreateInstance(DMSynth) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && synth) {
        IDMSynth8Vtbl_t *vt = *(IDMSynth8Vtbl_t **)synth;
        GuestMock clk, sink;
        mock_init(&clk, NULL, NULL);
        mock_init(&sink, NULL, NULL);
        CHECK(SUCCEEDED(vt->SetMasterClock(synth, &clk)), "SetMasterClock");
        CHECK(SUCCEEDED(vt->SetSynthSink(synth, &sink)), "SetSynthSink");
        sink.raise_on_slot3_null = 1; /* Init(NULL) raises SEH */
        int caught = 0;
        RUN_CATCH(caught, vt->Release(synth));
        CHECK(caught == 1, "DMSynth SEH unwind caught=%d", caught);
        CHECK(sink.slot3_null_calls == 1, "DMSynth sink Init(NULL) called=%d", sink.slot3_null_calls);
        CHECK(sink.releases == 1 && sink.refs == 1, "DMSynth sink drained releases=%ld refs=%ld", (long)sink.releases, (long)sink.refs);
        CHECK(clk.releases == 1 && clk.refs == 1, "DMSynth master_clock drained releases=%ld refs=%ld", (long)clk.releases, (long)clk.refs);
    }

    /* 1c. DirectMusicLoaderObj */
    void *loader = NULL;
    hr = CoCreateInstance(&CLSID_DMLoader_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMLoader8_t, &loader);
    CHECK(SUCCEEDED(hr) && loader != NULL, "CoCreateInstance(DMLoader) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && loader) {
        IDMLoader8Vtbl_t *vt = *(IDMLoader8Vtbl_t **)loader;
        GuestMock o1, o2;
        mock_init(&o1, &g_dmobj_vtbl, NULL);
        mock_init(&o2, &g_dmobj_vtbl, NULL);
        o1.obj_guid.Data1 = 0x11111111;
        o2.obj_guid.Data1 = 0x22222222;
        CHECK(SUCCEEDED(vt->CacheObject(loader, &o1)), "CacheObject o1");
        CHECK(SUCCEEDED(vt->CacheObject(loader, &o2)), "CacheObject o2");
        o2.raise_on_release = 1; /* popped first from cache_.back() */
        int caught = 0;
        RUN_CATCH(caught, vt->Release(loader));
        CHECK(caught == 1, "DMLoader SEH unwind caught=%d", caught);
        CHECK(o2.releases == 1, "DMLoader o2.releases=%ld", (long)o2.releases);
        CHECK(o1.releases == 1 && o1.refs == 1, "DMLoader o1 drained releases=%ld refs=%ld", (long)o1.releases, (long)o1.refs);
    }
}

/* ============================================================================
 * 2. xmllite.cpp: XmlReaderInputObj & XmlWriterOutputObj
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputCP)(IUnknown *, void *, UINT, BOOL, LPCWSTR, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputCP)(IUnknown *, void *, UINT, IUnknown **);

static void test_xmllite_chained_seh(void)
{
    HMODULE hm = LoadLibraryA("xmllite.dll");
    CHECK(hm != NULL, "LoadLibrary(xmllite.dll)");
    if (!hm) return;
    pfn_CreateXmlReaderInputCP fn_in = (pfn_CreateXmlReaderInputCP)GetProcAddress(hm, "CreateXmlReaderInputWithEncodingCodePage");
    pfn_CreateXmlWriterOutputCP fn_out = (pfn_CreateXmlWriterOutputCP)GetProcAddress(hm, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(fn_in != NULL && fn_out != NULL, "xmllite exports");
    if (fn_in) {
        GuestMock stm, mal;
        mock_init(&stm, NULL, NULL);
        mock_init(&mal, NULL, NULL);
        IUnknown *inp = NULL;
        HRESULT hr = fn_in((IUnknown *)&stm, &mal, 65001, TRUE, NULL, &inp);
        CHECK(SUCCEEDED(hr) && inp != NULL, "CreateXmlReaderInput hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && inp) {
            stm.raise_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(inp));
            CHECK(caught == 1, "XmlReaderInput SEH caught=%d", caught);
            CHECK(stm.releases == 1, "XmlReaderInput stm.releases=%ld", (long)stm.releases);
            CHECK(mal.releases == 1 && mal.refs == 1, "XmlReaderInput mal drained releases=%ld refs=%ld", (long)mal.releases, (long)mal.refs);
        }
    }
    if (fn_out) {
        GuestMock stm, mal;
        mock_init(&stm, NULL, NULL);
        mock_init(&mal, NULL, NULL);
        IUnknown *outp = NULL;
        HRESULT hr = fn_out((IUnknown *)&stm, &mal, 65001, &outp);
        CHECK(SUCCEEDED(hr) && outp != NULL, "CreateXmlWriterOutput hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && outp) {
            stm.raise_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(outp));
            CHECK(caught == 1, "XmlWriterOutput SEH caught=%d", caught);
            CHECK(stm.releases == 1, "XmlWriterOutput stm.releases=%ld", (long)stm.releases);
            CHECK(mal.releases == 1 && mal.refs == 1, "XmlWriterOutput mal drained releases=%ld refs=%ld", (long)mal.releases, (long)mal.refs);
        }
    }
    FreeLibrary(hm);
}

/* ============================================================================
 * 3. p3_com_sat.cpp (RoPropertySetImpl) & winrt_classes_ext.cpp (MediaTranscoderImpl)
 * ============================================================================ */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_RoInit)(int);
typedef void    (WINAPI *pfn_RoUninit)(void);
typedef HRESULT (WINAPI *pfn_RoActivate)(HSTRING_t, IUnknown **);
typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WinDeleteStr)(HSTRING_t);

static const GUID IID_IMap_HSTR_Obj_t = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A,0x2C,0x3B,0x95,0x39,0x50,0x6A,0xCA } };
static const GUID IID_IMediaTranscoder_t = { 0x190c99d2, 0xa0aa, 0x4d34, { 0x86,0xbc,0xee,0xd1,0xb1,0x2c,0x2f,0x5b } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Lookup)(void *, HSTRING_t, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING_t, BOOLEAN *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *Insert)(void *, HSTRING_t, void *, BOOLEAN *);
} IMapPropSetVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_TrimStartTime)(void *, int64_t);
    HRESULT (WINAPI *get_TrimStartTime)(void *, int64_t *);
    HRESULT (WINAPI *put_TrimStopTime)(void *, int64_t);
    HRESULT (WINAPI *get_TrimStopTime)(void *, int64_t *);
    HRESULT (WINAPI *put_AlwaysReencode)(void *, uint8_t);
    HRESULT (WINAPI *get_AlwaysReencode)(void *, uint8_t *);
    HRESULT (WINAPI *put_HardwareAccelerationEnabled)(void *, uint8_t);
    HRESULT (WINAPI *get_HardwareAccelerationEnabled)(void *, uint8_t *);
    HRESULT (WINAPI *AddAudioEffect)(void *, HSTRING_t);
    HRESULT (WINAPI *AddAudioEffectWithSettings)(void *, HSTRING_t, uint8_t, void *);
    HRESULT (WINAPI *AddVideoEffect)(void *, HSTRING_t);
    HRESULT (WINAPI *AddVideoEffectWithSettings)(void *, HSTRING_t, uint8_t, void *);
} IMediaTranscoderVtbl_t;

static void test_winrt_chained_seh(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    pfn_RoInit ro_init = (pfn_RoInit)GetProcAddress(combase, "RoInitialize");
    pfn_RoUninit ro_uninit = (pfn_RoUninit)GetProcAddress(combase, "RoUninitialize");
    pfn_RoActivate ro_act = (pfn_RoActivate)GetProcAddress(combase, "RoActivateInstance");
    pfn_WinCreateStr hstr_new = (pfn_WinCreateStr)GetProcAddress(combase, "WindowsCreateString");
    pfn_WinDeleteStr hstr_del = (pfn_WinDeleteStr)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(ro_init && ro_uninit && ro_act && hstr_new && hstr_del, "combase WinRT exports");
    if (!ro_init || !ro_act || !hstr_new || !hstr_del) { FreeLibrary(combase); return; }

    HRESULT ri = ro_init(1 /* RO_INIT_MULTITHREADED */);

    /* 3a. RoPropertySetImpl (wintypes!RoCreateNonAgilePropertySet) */
    HMODULE wintypes = LoadLibraryA("wintypes.dll");
    CHECK(wintypes != NULL, "LoadLibrary(wintypes.dll)");
    HSTRING_t k1 = NULL, k2 = NULL;
    hstr_new(L"a", 1, &k1);
    hstr_new(L"b", 1, &k2);
    HRESULT hr = E_FAIL;
    if (wintypes) {
        typedef HRESULT (WINAPI *pfn_RoCreateNonAgilePropertySet)(IUnknown **);
        pfn_RoCreateNonAgilePropertySet fn_ps = (pfn_RoCreateNonAgilePropertySet)GetProcAddress(wintypes, "RoCreateNonAgilePropertySet");
        CHECK(fn_ps != NULL, "RoCreateNonAgilePropertySet export");
        IUnknown *ps_unk = NULL;
        if (fn_ps) hr = fn_ps(&ps_unk);
        CHECK(SUCCEEDED(hr) && ps_unk != NULL, "RoCreateNonAgilePropertySet hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ps_unk) {
            void *map = NULL;
            hr = IUnknown_QueryInterface(ps_unk, &IID_IMap_HSTR_Obj_t, &map);
            IUnknown_Release(ps_unk);
            CHECK(SUCCEEDED(hr) && map != NULL, "QI IMap<HSTRING,Object> hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && map) {
                IMapPropSetVtbl_t *vt = *(IMapPropSetVtbl_t **)map;
                GuestMock v1, v2;
                mock_init(&v1, NULL, NULL);
                mock_init(&v2, NULL, NULL);
                BOOLEAN rep = 0;
                CHECK(SUCCEEDED(vt->Insert(map, k1, &v1, &rep)), "RoPropertySet Insert a");
                CHECK(SUCCEEDED(vt->Insert(map, k2, &v2, &rep)), "RoPropertySet Insert b");
                v1.raise_on_release = 1; /* key "a" is erased first from entries.begin() */
                int caught = 0;
                RUN_CATCH(caught, vt->Release(map));
                CHECK(caught == 1, "RoPropertySet SEH caught=%d", caught);
                CHECK(v1.releases == 1, "RoPropertySet v1.releases=%ld", (long)v1.releases);
                CHECK(v2.releases == 1 && v2.refs == 1, "RoPropertySet v2 drained releases=%ld refs=%ld", (long)v2.releases, (long)v2.refs);
            }
        }
        FreeLibrary(wintypes);
    }
    hstr_del(k1); hstr_del(k2);

    /* 3b. MediaTranscoderImpl */
    HSTRING_t cls_mt = NULL, eff1 = NULL, eff2 = NULL;
    hstr_new(L"Windows.Media.Transcoding.MediaTranscoder", 41, &cls_mt);
    hstr_new(L"AudioFx", 7, &eff1);
    hstr_new(L"VideoFx", 7, &eff2);
    IUnknown *mt_unk = NULL;
    hr = ro_act(cls_mt, &mt_unk);
    CHECK(SUCCEEDED(hr) && mt_unk != NULL, "RoActivateInstance(MediaTranscoder) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mt_unk) {
        void *mt = NULL;
        hr = IUnknown_QueryInterface(mt_unk, &IID_IMediaTranscoder_t, &mt);
        IUnknown_Release(mt_unk);
        CHECK(SUCCEEDED(hr) && mt != NULL, "QI IMediaTranscoder hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mt) {
            IMediaTranscoderVtbl_t *vt = *(IMediaTranscoderVtbl_t **)mt;
            GuestMock c1, c2;
            mock_init(&c1, NULL, NULL);
            mock_init(&c2, NULL, NULL);
            CHECK(SUCCEEDED(vt->AddAudioEffectWithSettings(mt, eff1, 1, &c1)), "AddAudioEffectWithSettings");
            CHECK(SUCCEEDED(vt->AddVideoEffectWithSettings(mt, eff2, 1, &c2)), "AddVideoEffectWithSettings");
            c1.raise_on_release = 1; /* audio_effects_ drained before video_effects_ */
            int caught = 0;
            RUN_CATCH(caught, vt->Release(mt));
            CHECK(caught == 1, "MediaTranscoder SEH caught=%d", caught);
            CHECK(c1.releases == 1, "MediaTranscoder c1.releases=%ld", (long)c1.releases);
            CHECK(c2.releases == 1 && c2.refs == 1, "MediaTranscoder c2 drained releases=%ld refs=%ld", (long)c2.releases, (long)c2.refs);
        }
    }
    hstr_del(cls_mt); hstr_del(eff1); hstr_del(eff2);

    if (SUCCEEDED(ri)) ro_uninit();
    FreeLibrary(combase);
}

/* ============================================================================
 * 4. mf_ext.cpp: StagingSurfaceWrapperObj & ReusableByteStream
 * ============================================================================ */
static const GUID IID_IDXGISurface_t  = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf,0x47,0x9e,0x23,0xbb,0xd2,0x60,0xec } };
static const GUID IID_IMFDXGIBuffer_t = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const GUID K_UNK_1 = { 0x11112222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0x01 } };
static const GUID K_UNK_2 = { 0x11112222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0x02 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetResource)(void *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(void *, UINT *);
    HRESULT (WINAPI *GetUnknown)(void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(void *, REFGUID, IUnknown *);
} IMFDXGIBufferVtbl_t;

typedef HRESULT (WINAPI *pfn_MFCreateStagingSurfaceWrapper)(void *, void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateReusableByteStream)(void *, void **);

static void test_mf_ext_chained_seh(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibrary(mfplat.dll)");
    if (!mfplat) return;
    pfn_MFCreateStagingSurfaceWrapper fn_stage = (pfn_MFCreateStagingSurfaceWrapper)GetProcAddress(mfplat, "MFCreateStagingSurfaceWrapper");
    pfn_MFCreateReusableByteStream fn_reuse = (pfn_MFCreateReusableByteStream)GetProcAddress(mfplat, "MFCreateReusableByteStream");
    CHECK(fn_stage != NULL && fn_reuse != NULL, "mfplat exports");

    if (fn_stage) {
        GuestMock surf, u1, u2;
        mock_init(&surf, NULL, &IID_IDXGISurface_t);
        mock_init(&u1, NULL, NULL);
        mock_init(&u2, NULL, NULL);
        IUnknown *wrap = NULL;
        HRESULT hr = fn_stage(&surf, NULL, (void **)&wrap);
        CHECK(SUCCEEDED(hr) && wrap != NULL, "MFCreateStagingSurfaceWrapper hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && wrap) {
            void *dxgi = NULL;
            hr = IUnknown_QueryInterface(wrap, &IID_IMFDXGIBuffer_t, &dxgi);
            CHECK(SUCCEEDED(hr) && dxgi != NULL, "QI IMFDXGIBuffer hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && dxgi) {
                IMFDXGIBufferVtbl_t *vt = *(IMFDXGIBufferVtbl_t **)dxgi;
                CHECK(SUCCEEDED(vt->SetUnknown(dxgi, &K_UNK_1, (IUnknown *)&u1)), "SetUnknown u1");
                CHECK(SUCCEEDED(vt->SetUnknown(dxgi, &K_UNK_2, (IUnknown *)&u2)), "SetUnknown u2");
                vt->Release(dxgi);
            }
            u2.raise_on_release = 1; /* popped first from unk_map_.back() */
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(wrap));
            CHECK(caught == 1, "StagingSurfaceWrapper SEH caught=%d", caught);
            CHECK(u2.releases == 1, "StagingSurfaceWrapper u2.releases=%ld", (long)u2.releases);
            CHECK(u1.releases == 1 && u1.refs == 1, "StagingSurfaceWrapper u1 drained releases=%ld refs=%ld", (long)u1.releases, (long)u1.refs);
            CHECK(surf.refs == 1, "StagingSurfaceWrapper surf drained refs=%ld", (long)surf.refs);
        }
    }

    if (fn_reuse) {
        GuestMock bs;
        mock_init(&bs, NULL, NULL);
        IUnknown *rbs = NULL;
        HRESULT hr = fn_reuse(&bs, (void **)&rbs);
        CHECK(SUCCEEDED(hr) && rbs != NULL, "MFCreateReusableByteStream hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rbs) {
            bs.raise_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(rbs));
            CHECK(caught == 1, "ReusableByteStream SEH caught=%d", caught);
            CHECK(bs.releases == 1 && bs.refs == 1, "ReusableByteStream bs drained releases=%ld refs=%ld", (long)bs.releases, (long)bs.refs);
        }
    }
    FreeLibrary(mfplat);
}

/* ============================================================================
 * 5. p2_web_script_classes.cpp: ActiveScriptEngineObj
 * ============================================================================ */
static const GUID CLSID_JScript_t     = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID CLSID_VBScript_t    = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID IID_IActiveScript_t = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_t = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID IID_IActiveScriptParse_t = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, uintptr_t, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, LPCWSTR, LPCWSTR, IUnknown *, LPCWSTR, uintptr_t, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_t;

static HRESULT WINAPI trig_get_ids_full(GuestMock *self, REFIID riid, LPOLESTR *names, UINT cNames, LCID lcid, DISPID *rgDispId)
{
    (void)self; (void)riid; (void)names; (void)lcid;
    if (cNames && rgDispId) rgDispId[0] = 1;
    return S_OK;
}
static HRESULT WINAPI trig_invoke(GuestMock *self, DISPID id, REFIID riid, LCID lcid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    (void)id; (void)riid; (void)lcid; (void)flags; (void)dp; (void)res; (void)ei; (void)argerr;
    if (self->raise_on_invoke) {
        self->invoke_calls++;
        self->raise_on_invoke = 0;
        RaiseException(EXC_H67_SEH, 0, 0, NULL);
    }
    return S_OK;
}
static const GuestMockVtbl g_trig_disp_vtbl = {
    mock_qi, mock_addref, mock_release,
    mock_stub,                                 /* 3: GetTypeInfoCount */
    mock_stub,                                 /* 4: GetTypeInfo */
    (HRESULT (WINAPI *)(GuestMock *, void *, void *, void *, void *))trig_get_ids_full, /* 5: GetIDsOfNames */
    (HRESULT (WINAPI *)(GuestMock *, void *, void *, void *, void *))trig_invoke,       /* 6: Invoke */
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub, mock_stub
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, void *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, LONG);
    HRESULT (WINAPI *GetScriptState)(void *, LONG *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, LPCWSTR, DWORD);
} IActiveScriptVtbl_t;

static HRESULT WINAPI site_get_lcid(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    (void)self; (void)a2; (void)a3; (void)a4;
    if (a1) *(LCID *)a1 = 0x0409;
    return S_OK;
}
static HRESULT WINAPI site_get_item_info(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    LPCWSTR name = (LPCWSTR)a1;
    DWORD mask = (DWORD)(uintptr_t)a2;
    IUnknown **ppunk = (IUnknown **)a3;
    void **ppti = (void **)a4;
    if (ppunk) *ppunk = NULL;
    if (ppti) *ppti = NULL;
    if ((mask & 1) && ppunk) {
        GuestMock *target = self->item_unk;
        if (name && wcscmp(name, L"hostB") == 0 && self->item_unk_b) target = self->item_unk_b;
        else if (name && wcscmp(name, L"hostTrig") == 0 && self->item_unk_trig) target = self->item_unk_trig;
        if (target) {
            mock_addref(target);
            *ppunk = (IUnknown *)target;
            return S_OK;
        }
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI site_on_state_change(GuestMock *self, void *a1, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a3; (void)a4;
    LONG st = (LONG)(intptr_t)a1;
    if (st == 4 /* SCRIPTSTATE_CLOSED */ && self->raise_on_state_closed) {
        self->state_closed_calls++;
        self->raise_on_state_closed = 0;
        RaiseException(EXC_H67_SEH, 0, 0, NULL);
    }
    return S_OK;
}

static const GuestMockVtbl g_script_site_vtbl = {
    mock_qi, mock_addref, mock_release,
    site_get_lcid,        /* 3: GetLCID */
    site_get_item_info,   /* 4: GetItemInfo */
    mock_stub,            /* 5: GetDocVersionString */
    mock_stub,            /* 6: OnScriptTerminate */
    site_on_state_change, /* 7: OnStateChange */
    mock_stub,            /* 8: OnScriptError */
    mock_stub,            /* 9: OnEnterScript */
    mock_stub,            /* 10: OnLeaveScript */
    mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub, mock_stub
};

static void test_activescript_chained_seh(void)
{
    void *as = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, &as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance(JScript) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && as) {
        IActiveScriptVtbl_t *vt = *(IActiveScriptVtbl_t **)as;
        GuestMock site, named_item;
        mock_init(&site, &g_script_site_vtbl, NULL);
        mock_init(&named_item, NULL, NULL);
        site.item_unk = &named_item;
        CHECK(SUCCEEDED(vt->SetScriptSite(as, &site)), "SetScriptSite");
        CHECK(SUCCEEDED(vt->AddNamedItem(as, L"hostObj", 0x2 /* SCRIPTITEM_ISVISIBLE */)), "AddNamedItem");
        site.raise_on_state_closed = 1;
        int caught = 0;
        RUN_CATCH(caught, vt->Release(as));
        CHECK(caught == 1, "ActiveScript SEH caught=%d", caught);
        CHECK(site.state_closed_calls == 1, "ActiveScript OnStateChange(CLOSED) called=%d", site.state_closed_calls);
        CHECK(site.refs == 1, "ActiveScript site drained refs=%ld", (long)site.refs);
        CHECK(named_item.refs == 1, "ActiveScript named_item drained refs=%ld", (long)named_item.refs);
    }

    /* 5b. Multi-item VBScript ActiveScriptEngineObj::destroy() drain:
     *     Class_Terminate raises SEH inside Close() BEFORE rt_->named_items is swapped,
     *     forcing destroy()'s retry loop to drain named_items directly:
     *       [0] hostA (unk=item_a)
     *       [1] hostB (unk=item_b, raises SEH in Release())
     *       [2] hostTrig (unk=trig, raises SEH in Invoke() during Class_Terminate)
     *       [3] hostCodeOnly (SCRIPTITEM_CODEONLY: code_disp != NULL, unk == NULL)
     *     Verifies trailing null-unk item does NOT cause early loop exit, and item_a is
     *     still drained after item_b's Release() raises SEH. */
    void *vbs = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, &vbs);
    CHECK(SUCCEEDED(hr) && vbs != NULL, "CoCreateInstance(VBScript) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vbs) {
        IActiveScriptVtbl_t *vt = *(IActiveScriptVtbl_t **)vbs;
        void *parse = NULL;
        hr = vt->QueryInterface(vbs, &IID_IActiveScriptParse_t, &parse);
        CHECK(SUCCEEDED(hr) && parse != NULL, "QI IActiveScriptParse hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && parse) {
            IActiveScriptParseVtbl_t *pvt = *(IActiveScriptParseVtbl_t **)parse;
            GuestMock site, item_a, item_b, trig;
            mock_init(&site, &g_script_site_vtbl, NULL);
            mock_init(&item_a, NULL, NULL);
            mock_init(&item_b, NULL, NULL);
            mock_init(&trig, &g_trig_disp_vtbl, &IID_IDispatch);
            site.item_unk = &item_a;
            site.item_unk_b = &item_b;
            site.item_unk_trig = &trig;
            CHECK(SUCCEEDED(vt->SetScriptSite(vbs, &site)), "VBScript SetScriptSite");
            CHECK(SUCCEEDED(pvt->InitNew(parse)), "VBScript InitNew");
            CHECK(SUCCEEDED(vt->AddNamedItem(vbs, L"hostA", 0x2 /* ISVISIBLE */)), "AddNamedItem hostA");
            CHECK(SUCCEEDED(vt->AddNamedItem(vbs, L"hostB", 0x2 /* ISVISIBLE */)), "AddNamedItem hostB");
            CHECK(SUCCEEDED(vt->AddNamedItem(vbs, L"hostTrig", 0x2 /* ISVISIBLE */)), "AddNamedItem hostTrig");
            CHECK(SUCCEEDED(vt->AddNamedItem(vbs, L"hostCodeOnly", 0x200 /* SCRIPTITEM_CODEONLY */)), "AddNamedItem hostCodeOnly");
            const WCHAR *code =
                L"Class Boom\r\n"
                L"  Private Sub Class_Terminate()\r\n"
                L"    hostTrig.Ping\r\n"
                L"  End Sub\r\n"
                L"End Class\r\n"
                L"Dim g_a, g_b, g_o\r\n"
                L"g_a = IsObject(hostA)\r\n"
                L"g_b = IsObject(hostB)\r\n"
                L"Set g_o = New Boom\r\n";
            CHECK(SUCCEEDED(pvt->ParseScriptText(parse, code, NULL, NULL, NULL, 0, 0, 0, NULL, NULL)), "VBScript ParseScriptText");
            CHECK(SUCCEEDED(vt->SetScriptState(vbs, 1 /* STARTED */)), "VBScript SetScriptState(STARTED)");
            pvt->Release(parse);
            CHECK(item_a.refs >= 2 && item_b.refs >= 2, "VBScript resolved hostA/hostB refs=(%ld,%ld)", (long)item_a.refs, (long)item_b.refs);
            trig.raise_on_invoke = 1;
            item_b.raise_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, vt->Release(vbs));
            CHECK(caught == 1, "VBScript multi-item SEH caught=%d", caught);
            CHECK(trig.invoke_calls == 1, "VBScript Class_Terminate fired=%d", trig.invoke_calls);
            CHECK(item_b.releases >= 1 && item_b.refs == 1, "VBScript item_b drained releases=%ld refs=%ld", (long)item_b.releases, (long)item_b.refs);
            CHECK(item_a.releases >= 1 && item_a.refs == 1, "VBScript item_a drained past null-unk trailing item releases=%ld refs=%ld", (long)item_a.releases, (long)item_a.refs);
            CHECK(trig.refs == 1, "VBScript trig drained refs=%ld", (long)trig.refs);
            CHECK(site.refs == 1, "VBScript site drained refs=%ld", (long)site.refs);
        } else {
            vt->Release(vbs);
        }
    }
}

/* ============================================================================
 * 6. dxva2.cpp: DeviceManager9
 * ============================================================================ */
static const GUID IID_ID3DDevice9_t   = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb } };
static const GUID IID_IDXVADecSvc_t   = { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf,0x55,0x00,0x05,0x4e,0x43,0xff,0x02 } };
static const GUID IID_IDXVAProcSvc_t  = { 0xfc51a552, 0xd5e7, 0x11d9, { 0xaf,0x55,0x00,0x05,0x4e,0x43,0xff,0x02 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *TestDevice)(void *, HANDLE);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, void **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(void *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
} ID3DDevMgr9Vtbl_t;

typedef HRESULT (WINAPI *pfn_DXVA2CreateDevMgr9)(UINT *, void **);

static void test_dxva2_chained_seh(void)
{
    HMODULE dxva2 = LoadLibraryA("dxva2.dll");
    CHECK(dxva2 != NULL, "LoadLibrary(dxva2.dll)");
    if (!dxva2) return;
    pfn_DXVA2CreateDevMgr9 fn_create = (pfn_DXVA2CreateDevMgr9)GetProcAddress(dxva2, "DXVA2CreateDirect3DDeviceManager9");
    CHECK(fn_create != NULL, "DXVA2CreateDirect3DDeviceManager9 export");
    if (fn_create) {
        UINT tok = 0;
        void *mgr = NULL;
        HRESULT hr = fn_create(&tok, &mgr);
        CHECK(SUCCEEDED(hr) && mgr != NULL, "DXVA2CreateDevMgr9 hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mgr) {
            ID3DDevMgr9Vtbl_t *vt = *(ID3DDevMgr9Vtbl_t **)mgr;
            GuestMock d3d9;
            mock_init(&d3d9, NULL, &IID_ID3DDevice9_t);
            CHECK(SUCCEEDED(vt->ResetDevice(mgr, (IUnknown *)&d3d9, tok)), "ResetDevice");
            HANDLE h = NULL;
            CHECK(SUCCEEDED(vt->OpenDeviceHandle(mgr, &h)) && h != NULL, "OpenDeviceHandle");
            void *psvc = NULL, *dsvc = NULL;
            if (h) {
                if (SUCCEEDED(vt->GetVideoService(mgr, h, &IID_IDXVAProcSvc_t, &psvc)) && psvc)
                    IUnknown_Release((IUnknown *)psvc);
                if (SUCCEEDED(vt->GetVideoService(mgr, h, &IID_IDXVADecSvc_t, &dsvc)) && dsvc)
                    IUnknown_Release((IUnknown *)dsvc);
            }
            CHECK(d3d9.refs >= 3, "DeviceManager9 holds >=3 refs (proc+dec+h_), got %ld", (long)d3d9.refs);
            /* Raise SEH on the very first Release() during DeviceManager9::Release() */
            d3d9.raise_on_release = 1;
            d3d9.raise_release_nth = d3d9.releases + 1;
            int caught = 0;
            RUN_CATCH(caught, vt->Release(mgr));
            CHECK(caught == 1, "DeviceManager9 SEH caught=%d", caught);
            CHECK(d3d9.refs == 1, "DeviceManager9 drained ALL D3D9 refs back to 1, got %ld", (long)d3d9.refs);
        }
    }
    FreeLibrary(dxva2);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, h67_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT ci = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dmusic_chained_seh();
    test_xmllite_chained_seh();
    test_winrt_chained_seh();
    test_mf_ext_chained_seh();
    test_activescript_chained_seh();
    test_dxva2_chained_seh();

    if (SUCCEEDED(ci)) CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("TEST_H67_P1_DLK2_1440 %s (%d checks, %d fails)\n", g_fails ? "FAIL" : "OK", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
