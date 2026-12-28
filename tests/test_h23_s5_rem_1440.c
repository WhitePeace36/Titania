/*
 * Bug Hunt 23 Slice 5 remainder regression test (test_h23_s5_rem_1440), dual-arch:
 *   1. P0 mfsinks.cpp: TerminateThread + SEH unwind during rateless ProcessSample sync render
 *      never hangs IMFMediaSink::Shutdown().
 *   2. P0 + P1 msxml.cpp: doc_lock_pin contention under SuspendThread/ResumeThread (no stranded
 *      futex deadlock), upfront *out/BSTR probes on create* and NodeList methods (no iterator
 *      mutation on bad *out).
 *   3. P1 mfsession.cpp: get_node_transform CallRefs SEH unwind (no ref leak) + truncated
 *      IMFMediaType in MF_E_TRANSFORM_STREAM_CHANGE (probed before GetGUID, released cleanly).
 *   4. P1 wininet.cpp: HANDLE_CREATED / HANDLE_CLOSING SEH unwind across InternetConnectA/W
 *      (with password wipe), HttpOpenRequestA, and parent+child InternetCloseHandle.
 *   5. P1 mf_ext_asf.cpp: AsfStreamSelector bad out-ptr probes + AsfSink::drain write_all SEH unwind.
 *   6. P1 wmvcore.cpp: IWMProfileManager bad out-ptrs, truncated IWMProfile3/IWMStreamConfig
 *      Release + SaveProfile SEH unwind, IWMWriter::BeginWriting SEH unwind + clean retry.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml6.h>
#include <wininet.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002355u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

static const GUID kGUID_NULL = { 0 };
static const GUID kMF_SAMPLEGRABBERSINK_IGNORE_CLOCK = { 0x0efda2c0, 0x2b69, 0x4e2e, { 0xab, 0x8d, 0x46, 0xdc, 0xbf, 0xf7, 0xd2, 0x5d } };

static IMFMediaType *make_pcm_mt(void)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    return mt;
}

static IMFSample *make_sample(DWORD bytes)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    if (FAILED(MFCreateSample(&s))) return NULL;
    if (FAILED(MFCreateMemoryBuffer(bytes, &b))) { IMFSample_Release(s); return NULL; }
    IMFMediaBuffer_SetCurrentLength(b, bytes);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, 0);
    IMFSample_SetSampleDuration(s, 100000);
    return s;
}

/* ============================================================================
 * 1. P0 mfsinks.cpp: TerminateThread + SEH unwind during ProcessSample render
 * ============================================================================ */
typedef struct GrabCb {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    int mode; /* 1=raise SEH, 2=signal entered & block */
    HANDLE entered_ev;
    HANDLE release_ev;
} GrabCb;

static HRESULT WINAPI gcb_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClockStateSink) ||
        IsEqualIID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gcb_add(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedIncrement(&((GrabCb *)i)->ref); }
static ULONG WINAPI gcb_rel(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedDecrement(&((GrabCb *)i)->ref); }
static HRESULT WINAPI gcb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i;(void)s;(void)o; return S_OK; }
static HRESULT WINAPI gcb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI gcb_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI gcb_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI gcb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i;(void)s;(void)r; return S_OK; }
static HRESULT WINAPI gcb_setclk(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i;(void)c; return S_OK; }
static HRESULT WINAPI gcb_proc(IMFSampleGrabberSinkCallback *i, REFGUID maj, DWORD fl, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    GrabCb *g = (GrabCb *)i;
    (void)maj;(void)fl;(void)t;(void)d;(void)b;(void)sz;
    if (g->mode == 1) raise_it();
    if (g->mode == 2) {
        SetEvent(g->entered_ev);
        WaitForSingleObject(g->release_ev, 5000);
    }
    return S_OK;
}
static HRESULT WINAPI gcb_shut(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gcb_vtbl = {
    gcb_qi, gcb_add, gcb_rel, gcb_start, gcb_stop, gcb_pause, gcb_restart, gcb_rate,
    gcb_setclk, gcb_proc, gcb_shut
};

typedef struct { IMFStreamSink *ss; IMFSample *smp; } ProcCtx;
static void proc_seh_fn(void *arg) { ProcCtx *c = (ProcCtx *)arg; IMFStreamSink_ProcessSample(c->ss, c->smp); }
static DWORD WINAPI proc_thr_fn(void *arg) { ProcCtx *c = (ProcCtx *)arg; IMFStreamSink_ProcessSample(c->ss, c->smp); return 0; }

static void test_mfsinks_terminate_render(void)
{
    IMFMediaType *mt = make_pcm_mt();
    CHECK(mt != NULL, "mfsinks pcm mt");
    if (!mt) return;

    /* 1a: SEH unwind during rateless ProcessSample -> Shutdown() completes cleanly */
    /* 1b: TerminateThread during rateless ProcessSample -> Shutdown() completes cleanly */
    for (int sub = 0; sub < 2; sub++) {
        GrabCb cb;
        memset(&cb, 0, sizeof(cb));
        cb.iface.lpVtbl = &g_gcb_vtbl;
        cb.ref = 1;
        cb.mode = (sub == 0) ? 1 : 2;
        cb.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        cb.release_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

        IMFActivate *act = NULL;
        HRESULT hr = MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act);
        CHECK(SUCCEEDED(hr) && act, "mfsinks[%d] create grabber activate hr=0x%lx", sub, (unsigned long)hr);
        if (act) {
            IMFActivate_SetUINT32(act, &kMF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
            IMFMediaSink *sink = NULL;
            hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
            CHECK(SUCCEEDED(hr) && sink, "mfsinks[%d] activate sink hr=0x%lx", sub, (unsigned long)hr);
            if (sink) {
                IMFPresentationClock *clk = NULL;
                IMFPresentationTimeSource *ts = NULL;
                MFCreatePresentationClock(&clk);
                MFCreateSystemTimeSource(&ts);
                IMFPresentationClock_SetTimeSource(clk, ts);
                IMFMediaSink_SetPresentationClock(sink, clk);
                IMFPresentationClock_Start(clk, 0);

                IMFStreamSink *ss = NULL;
                hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
                CHECK(SUCCEEDED(hr) && ss, "mfsinks[%d] get stream sink hr=0x%lx", sub, (unsigned long)hr);
                IMFSample *smp = make_sample(64);
                if (ss && smp) {
                    ProcCtx ctx = { ss, smp };
                    if (sub == 0) {
                        CHECK(unwinds(proc_seh_fn, &ctx), "mfsinks[0] ProcessSample SEH caught");
                    } else {
                        HANDLE th = CreateThread(NULL, 0, proc_thr_fn, &ctx, 0, NULL);
                        CHECK(th != NULL, "mfsinks[1] CreateThread");
                        if (th) {
                            DWORD w = WaitForSingleObject(cb.entered_ev, 2000);
                            CHECK(w == WAIT_OBJECT_0, "mfsinks[1] entered OnProcessSample (w=%lu)", (unsigned long)w);
                            BOOL ok = TerminateThread(th, 1);
                            CHECK(ok, "mfsinks[1] TerminateThread");
                            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "mfsinks[1] thread terminated");
                            CloseHandle(th);
                        }
                    }
                }
                DWORD t0 = GetTickCount();
                hr = IMFMediaSink_Shutdown(sink);
                DWORD dt = GetTickCount() - t0;
                CHECK(SUCCEEDED(hr) && dt < 2000, "mfsinks[%d] Shutdown after unwind/term hr=0x%lx dt=%lu", sub, (unsigned long)hr, (unsigned long)dt);
                if (smp) IMFSample_Release(smp);
                if (ss) IMFStreamSink_Release(ss);
                IMFPresentationClock_Stop(clk);
                IMFPresentationTimeSource_Release(ts);
                IMFPresentationClock_Release(clk);
                IMFMediaSink_Release(sink);
            }
            IMFActivate_Release(act);
        }
        CloseHandle(cb.entered_ev);
        CloseHandle(cb.release_ev);
    }
    IMFMediaType_Release(mt);
}

/* ============================================================================
 * 2. P0 + P1 msxml.cpp: doc_lock_pin SuspendThread + upfront probes & NodeList
 * ============================================================================ */
typedef struct { IXMLDOMDocument *doc; volatile LONG stop; } XmlThrCtx;
static DWORD WINAPI xml_contend_thr(void *arg)
{
    XmlThrCtx *c = (XmlThrCtx *)arg;
    BSTR t = SysAllocString(L"hi");
    for (int i = 0; i < 80 && !c->stop; i++) {
        IXMLDOMText *tx = NULL;
        if (SUCCEEDED(IXMLDOMDocument_createTextNode(c->doc, t, &tx)) && tx) IXMLDOMText_Release(tx);
        IXMLDOMNodeList *nl = NULL;
        if (SUCCEEDED(IXMLDOMDocument_get_childNodes(c->doc, &nl)) && nl) IXMLDOMNodeList_Release(nl);
    }
    SysFreeString(t);
    return 0;
}

static void test_msxml_doc_lock_and_probes(void *bad)
{
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc, "msxml CoCreateInstance hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    BSTR xml = SysAllocString(L"<root><a/><b/></root>");
    VARIANT_BOOL loaded = VARIANT_FALSE;
    hr = IXMLDOMDocument_loadXML(doc, xml, &loaded);
    SysFreeString(xml);
    CHECK(SUCCEEDED(hr) && loaded == VARIANT_TRUE, "msxml loadXML hr=0x%lx", (unsigned long)hr);

    /* 2a: doc_lock_pin contention + SuspendThread/ResumeThread (SUSP-FUTEX-1 sibling) */
    XmlThrCtx xctx = { doc, 0 };
    HANDLE th[3];
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, xml_contend_thr, &xctx, 0, NULL);
    for (int r = 0; r < 12; r++) {
        if (th[0] && SuspendThread(th[0]) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(th[0]);
        }
    }
    DWORD w = WaitForMultipleObjects(3, th, TRUE, 3000);
    CHECK(w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + 3, "msxml doc_lock_pin 3-thread suspend join w=%lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) if (th[i]) CloseHandle(th[i]);

    /* 2b: bad *out and bad BSTR probes on Document::create* */
    BSTR good = SysAllocString(L"ok");
    BSTR bad_bstr = (BSTR)bad;
    CHECK(IXMLDOMDocument_createElement(doc, good, (IXMLDOMElement **)bad) == E_INVALIDARG, "createElement bad out");
    CHECK(IXMLDOMDocument_createElement(doc, bad_bstr, (IXMLDOMElement **)&doc) == E_INVALIDARG, "createElement bad bstr");
    CHECK(IXMLDOMDocument_createDocumentFragment(doc, (IXMLDOMDocumentFragment **)bad) == E_INVALIDARG, "createDocumentFragment bad out");
    CHECK(IXMLDOMDocument_createTextNode(doc, good, (IXMLDOMText **)bad) == E_INVALIDARG, "createTextNode bad out");
    IXMLDOMText *tx = NULL;
    CHECK(IXMLDOMDocument_createTextNode(doc, bad_bstr, &tx) == E_INVALIDARG && !tx, "createTextNode bad bstr");
    CHECK(IXMLDOMDocument_createComment(doc, good, (IXMLDOMComment **)bad) == E_INVALIDARG, "createComment bad out");
    IXMLDOMComment *cm = NULL;
    CHECK(IXMLDOMDocument_createComment(doc, bad_bstr, &cm) == E_INVALIDARG && !cm, "createComment bad bstr");
    CHECK(IXMLDOMDocument_createCDATASection(doc, good, (IXMLDOMCDATASection **)bad) == E_INVALIDARG, "createCDATASection bad out");
    IXMLDOMCDATASection *cd = NULL;
    CHECK(IXMLDOMDocument_createCDATASection(doc, bad_bstr, &cd) == E_INVALIDARG && !cd, "createCDATASection bad bstr");
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, good, good, (IXMLDOMProcessingInstruction **)bad) == E_INVALIDARG, "createPI bad out");
    IXMLDOMProcessingInstruction *pi = NULL;
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, bad_bstr, good, &pi) == E_INVALIDARG && !pi, "createPI bad target");
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, good, bad_bstr, &pi) == E_INVALIDARG && !pi, "createPI bad data");
    CHECK(IXMLDOMDocument_createAttribute(doc, good, (IXMLDOMAttribute **)bad) == E_INVALIDARG, "createAttribute bad out");
    IXMLDOMAttribute *at = NULL;
    CHECK(IXMLDOMDocument_createAttribute(doc, bad_bstr, &at) == E_INVALIDARG && !at, "createAttribute bad bstr");
    CHECK(IXMLDOMDocument_createEntityReference(doc, good, (IXMLDOMEntityReference **)bad) == E_INVALIDARG, "createEntityReference bad out");
    IXMLDOMEntityReference *er = NULL;
    CHECK(IXMLDOMDocument_createEntityReference(doc, bad_bstr, &er) == E_INVALIDARG && !er, "createEntityReference bad bstr");
    SysFreeString(good);

    /* 2c: NodeList bad *out must not mutate iterator state */
    IXMLDOMElement *root = NULL;
    hr = IXMLDOMDocument_get_documentElement(doc, &root);
    CHECK(SUCCEEDED(hr) && root, "msxml root");
    if (root) {
        IXMLDOMNodeList *nl = NULL;
        hr = IXMLDOMElement_get_childNodes(root, &nl);
        CHECK(SUCCEEDED(hr) && nl, "msxml childNodes");
        if (nl) {
            CHECK(IXMLDOMNodeList_get_length(nl, (LONG *)bad) == E_INVALIDARG, "NodeList get_length bad out");
            LONG len = 0;
            CHECK(IXMLDOMNodeList_get_length(nl, &len) == S_OK && len == 2, "NodeList get_length=%ld", (long)len);
            CHECK(IXMLDOMNodeList_get_item(nl, 0, (IXMLDOMNode **)bad) == E_INVALIDARG, "NodeList get_item bad out");
            CHECK(IXMLDOMNodeList_nextNode(nl, (IXMLDOMNode **)bad) == E_INVALIDARG, "NodeList nextNode bad out");
            IXMLDOMNode *n0 = NULL, *n1 = NULL, *n2 = NULL;
            CHECK(IXMLDOMNodeList_nextNode(nl, &n0) == S_OK && n0, "NodeList nextNode[0] intact after bad out");
            if (n0) {
                BSTR nm = NULL;
                IXMLDOMNode_get_nodeName(n0, &nm);
                CHECK(nm && wcscmp(nm, L"a") == 0, "NodeList nextNode[0] is <a>");
                if (nm) SysFreeString(nm);
                IXMLDOMNode_Release(n0);
            }
            CHECK(IXMLDOMNodeList_nextNode(nl, &n1) == S_OK && n1, "NodeList nextNode[1]");
            if (n1) IXMLDOMNode_Release(n1);
            CHECK(IXMLDOMNodeList_nextNode(nl, &n2) == S_FALSE && !n2, "NodeList nextNode end");
            IXMLDOMNodeList_Release(nl);
        }
        IXMLDOMElement_Release(root);
    }
    IXMLDOMDocument_Release(doc);
}

/* ============================================================================
 * 3. P1 mfsession.cpp: get_node_transform CallRefs SEH + truncated IMFMediaType
 * ============================================================================ */
typedef struct RaiseUnk {
    IUnknown iface;
    LONG ref;
    int raise_qi;
} RaiseUnk;

static HRESULT WINAPI ru_qi(IUnknown *i, REFIID iid, void **out)
{
    RaiseUnk *r = (RaiseUnk *)i;
    if (out) *out = NULL;
    if (r->raise_qi && IsEqualIID(iid, &IID_IMFTransform)) raise_it();
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = i; IUnknown_AddRef(i); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ru_add(IUnknown *i) { return (ULONG)InterlockedIncrement(&((RaiseUnk *)i)->ref); }
static ULONG WINAPI ru_rel(IUnknown *i) { return (ULONG)InterlockedDecrement(&((RaiseUnk *)i)->ref); }
static IUnknownVtbl g_ru_vtbl = { ru_qi, ru_add, ru_rel };

typedef struct { IMFTopoLoader *tl; IMFTopology *in_t; IMFTopology *out_t; } LoadCtx;
static void topo_load_fn(void *arg)
{
    LoadCtx *c = (LoadCtx *)arg;
    IMFTopoLoader_Load(c->tl, c->in_t, &c->out_t, NULL);
}

/* Truncated 3-slot IMFMediaType (slots 3..32 are NULL) */
typedef struct TruncMT {
    void *vtbl;
    LONG ref;
    LONG rel_calls;
} TruncMT;
static HRESULT WINAPI tmt_qi(void *i, REFIID iid, void **out) { (void)i;(void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tmt_add(void *i) { return (ULONG)InterlockedIncrement(&((TruncMT *)i)->ref); }
static ULONG WINAPI tmt_rel(void *i)
{
    TruncMT *t = (TruncMT *)i;
    InterlockedIncrement(&t->rel_calls);
    return (ULONG)InterlockedDecrement(&t->ref);
}
static void *g_tmt_vtbl[33] = { (void *)tmt_qi, (void *)tmt_add, (void *)tmt_rel };

/* Minimal MockMFT that returns MF_E_TRANSFORM_STREAM_CHANGE once, then hands out TruncMT at index 0 */
typedef struct ScMft {
    IMFTransform iface;
    LONG ref;
    IMFMediaType *real_mt;
    TruncMT *trunc_mt;
    int fired_change;
    int set_ok;
} ScMft;

static HRESULT WINAPI sm_qi(IMFTransform *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFTransform)) { *out = i; IMFTransform_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sm_add(IMFTransform *i) { return (ULONG)InterlockedIncrement(&((ScMft *)i)->ref); }
static ULONG WINAPI sm_rel(IMFTransform *i) { return (ULONG)InterlockedDecrement(&((ScMft *)i)->ref); }
static HRESULT WINAPI sm_get_limits(IMFTransform *i, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)i; *a=1;*b=1;*c=1;*d=1; return S_OK; }
static HRESULT WINAPI sm_get_cnt(IMFTransform *i, DWORD *in, DWORD *out) { (void)i; *in=1; *out=1; return S_OK; }
static HRESULT WINAPI sm_get_ids(IMFTransform *i, DWORD ic, DWORD *ii, DWORD oc, DWORD *oi) { (void)i;(void)ic;(void)ii;(void)oc;(void)oi; return E_NOTIMPL; }
static HRESULT WINAPI sm_get_in_info(IMFTransform *i, DWORD id, MFT_INPUT_STREAM_INFO *info) { (void)i;(void)id; memset(info,0,sizeof(*info)); return S_OK; }
static HRESULT WINAPI sm_get_out_info(IMFTransform *i, DWORD id, MFT_OUTPUT_STREAM_INFO *info) { (void)i;(void)id; memset(info,0,sizeof(*info)); info->cbSize=64; return S_OK; }
static HRESULT WINAPI sm_get_attrs(IMFTransform *i, IMFAttributes **a) { (void)i; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sm_get_in_attrs(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i;(void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sm_get_out_attrs(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i;(void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sm_del_in(IMFTransform *i, DWORD id) { (void)i;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI sm_add_in(IMFTransform *i, DWORD c, DWORD *ids) { (void)i;(void)c;(void)ids; return E_NOTIMPL; }
static HRESULT WINAPI sm_get_in_avail(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{
    ScMft *m = (ScMft *)i; (void)id;
    if (idx > 0) return MF_E_NO_MORE_TYPES;
    *t = m->real_mt; IMFMediaType_AddRef(*t); return S_OK;
}
static HRESULT WINAPI sm_get_out_avail(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{
    ScMft *m = (ScMft *)i; (void)id;
    if (m->fired_change) {
        if (idx == 0) {
            InterlockedIncrement(&m->trunc_mt->ref);
            *t = (IMFMediaType *)m->trunc_mt;
            return S_OK;
        }
        if (idx == 1) {
            *t = m->real_mt; IMFMediaType_AddRef(*t); return S_OK;
        }
        return MF_E_NO_MORE_TYPES;
    }
    if (idx > 0) return MF_E_NO_MORE_TYPES;
    *t = m->real_mt; IMFMediaType_AddRef(*t); return S_OK;
}
static HRESULT WINAPI sm_set_in(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f) { (void)i;(void)id;(void)t;(void)f; return S_OK; }
static HRESULT WINAPI sm_set_out(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f)
{
    ScMft *m = (ScMft *)i; (void)id;(void)t;(void)f;
    if (m->fired_change) m->set_ok = 1;
    return S_OK;
}
static HRESULT WINAPI sm_get_in_cur(IMFTransform *i, DWORD id, IMFMediaType **t) { ScMft *m = (ScMft *)i; (void)id; *t = m->real_mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI sm_get_out_cur(IMFTransform *i, DWORD id, IMFMediaType **t) { ScMft *m = (ScMft *)i; (void)id; *t = m->real_mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI sm_get_in_st(IMFTransform *i, DWORD id, DWORD *f) { (void)i;(void)id; *f = MFT_INPUT_STATUS_ACCEPT_DATA; return S_OK; }
static HRESULT WINAPI sm_get_out_st(IMFTransform *i, DWORD *f) { (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI sm_set_bounds(IMFTransform *i, LONGLONG a, LONGLONG b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI sm_proc_ev(IMFTransform *i, DWORD id, IMFMediaEvent *e) { (void)i;(void)id;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI sm_proc_msg(IMFTransform *i, MFT_MESSAGE_TYPE m, ULONG_PTR p) { (void)i;(void)m;(void)p; return S_OK; }
static HRESULT WINAPI sm_proc_in(IMFTransform *i, DWORD id, IMFSample *s, DWORD f) { (void)i;(void)id;(void)s;(void)f; return S_OK; }
static HRESULT WINAPI sm_proc_out(IMFTransform *i, DWORD f, DWORD c, MFT_OUTPUT_DATA_BUFFER *b, DWORD *st)
{
    ScMft *m = (ScMft *)i; (void)f;(void)c;(void)b; *st = 0;
    if (!m->fired_change) { m->fired_change = 1; return MF_E_TRANSFORM_STREAM_CHANGE; }
    return MF_E_TRANSFORM_NEED_MORE_INPUT;
}
static IMFTransformVtbl g_sm_vtbl = {
    sm_qi, sm_add, sm_rel, sm_get_limits, sm_get_cnt, sm_get_ids, sm_get_in_info, sm_get_out_info,
    sm_get_attrs, sm_get_in_attrs, sm_get_out_attrs, sm_del_in, sm_add_in, sm_get_in_avail,
    sm_get_out_avail, sm_set_in, sm_set_out, sm_get_in_cur, sm_get_out_cur, sm_get_in_st,
    sm_get_out_st, sm_set_bounds, sm_proc_ev, sm_proc_msg, sm_proc_in, sm_proc_out
};

/* Minimal source + stream for 3b */
typedef struct MiniSrc MiniSrc;
typedef struct MiniStr {
    IMFMediaStream iface;
    MiniSrc *parent;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
} MiniStr;
struct MiniSrc {
    IMFMediaSource iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    MiniStr st;
};
static HRESULT WINAPI mstr_qi(IMFMediaStream *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaStream)) { *o = i; IMFMediaStream_AddRef(i); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mstr_add(IMFMediaStream *i) { return (ULONG)InterlockedIncrement(&((MiniStr *)i)->parent->ref); }
static ULONG WINAPI mstr_rel(IMFMediaStream *i) { return (ULONG)InterlockedDecrement(&((MiniStr *)i)->parent->ref); }
static HRESULT WINAPI mstr_ge(IMFMediaStream *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MiniStr *)i)->q, f, e); }
static HRESULT WINAPI mstr_bge(IMFMediaStream *i, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((MiniStr *)i)->q, c, s); }
static HRESULT WINAPI mstr_ege(IMFMediaStream *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MiniStr *)i)->q, r, e); }
static HRESULT WINAPI mstr_qe(IMFMediaStream *i, MediaEventType t, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MiniStr *)i)->q, t, g, h, v); }
static HRESULT WINAPI mstr_src(IMFMediaStream *i, IMFMediaSource **s) { *s = &((MiniStr *)i)->parent->iface; IMFMediaSource_AddRef(*s); return S_OK; }
static HRESULT WINAPI mstr_sd(IMFMediaStream *i, IMFStreamDescriptor **sd) { *sd = ((MiniStr *)i)->sd; IMFStreamDescriptor_AddRef(*sd); return S_OK; }
static HRESULT WINAPI mstr_req(IMFMediaStream *i, IUnknown *tok)
{
    (void)tok;
    IMFMediaEventQueue_QueueEventParamVar(((MiniStr *)i)->q, MEEndOfStream, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static IMFMediaStreamVtbl g_mstr_vtbl = { mstr_qi, mstr_add, mstr_rel, mstr_ge, mstr_bge, mstr_ege, mstr_qe, mstr_src, mstr_sd, mstr_req };

static HRESULT WINAPI msrc_qi(IMFMediaSource *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) { *o = i; IMFMediaSource_AddRef(i); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msrc_add(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&((MiniSrc *)i)->ref); }
static ULONG WINAPI msrc_rel(IMFMediaSource *i) { return (ULONG)InterlockedDecrement(&((MiniSrc *)i)->ref); }
static HRESULT WINAPI msrc_ge(IMFMediaSource *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MiniSrc *)i)->q, f, e); }
static HRESULT WINAPI msrc_bge(IMFMediaSource *i, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((MiniSrc *)i)->q, c, s); }
static HRESULT WINAPI msrc_ege(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MiniSrc *)i)->q, r, e); }
static HRESULT WINAPI msrc_qe(IMFMediaSource *i, MediaEventType t, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MiniSrc *)i)->q, t, g, h, v); }
static HRESULT WINAPI msrc_chars(IMFMediaSource *i, DWORD *c) { (void)i; *c = 0; return S_OK; }
static HRESULT WINAPI msrc_cpd(IMFMediaSource *i, IMFPresentationDescriptor **pd) { *pd = ((MiniSrc *)i)->pd; IMFPresentationDescriptor_AddRef(*pd); return S_OK; }
static HRESULT WINAPI msrc_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos)
{
    MiniSrc *s = (MiniSrc *)i; (void)pd;(void)tf;(void)pos;
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MENewStream, &kGUID_NULL, S_OK, (IUnknown *)&s->st.iface);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &kGUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamStarted, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI msrc_stop(IMFMediaSource *i) { IMFMediaEventQueue_QueueEventParamVar(((MiniSrc *)i)->q, MESourceStopped, &kGUID_NULL, S_OK, NULL); return S_OK; }
static HRESULT WINAPI msrc_pause(IMFMediaSource *i) { IMFMediaEventQueue_QueueEventParamVar(((MiniSrc *)i)->q, MESourcePaused, &kGUID_NULL, S_OK, NULL); return S_OK; }
static HRESULT WINAPI msrc_shut(IMFMediaSource *i)
{
    MiniSrc *s = (MiniSrc *)i;
    IMFMediaEventQueue_Shutdown(s->st.q);
    IMFMediaEventQueue_Shutdown(s->q);
    return S_OK;
}
static IMFMediaSourceVtbl g_msrc_vtbl = { msrc_qi, msrc_add, msrc_rel, msrc_ge, msrc_bge, msrc_ege, msrc_qe, msrc_chars, msrc_cpd, msrc_start, msrc_stop, msrc_pause, msrc_shut };

static void test_mfsession_probes_and_unwind(void)
{
    IMFMediaType *mt = make_pcm_mt();
    CHECK(mt != NULL, "mfsession pcm mt");
    if (!mt) return;

    /* 3a: get_node_transform CallRefs SEH unwind -> no ref leak on RaiseUnk */
    MiniSrc src;
    memset(&src, 0, sizeof(src));
    src.iface.lpVtbl = &g_msrc_vtbl;
    src.ref = 1;
    MFCreateEventQueue(&src.q);
    src.st.iface.lpVtbl = &g_mstr_vtbl;
    src.st.parent = &src;
    MFCreateEventQueue(&src.st.q);
    MFCreateStreamDescriptor(0, 1, &mt, &src.st.sd);
    IMFMediaTypeHandler *sdh = NULL;
    IMFStreamDescriptor_GetMediaTypeHandler(src.st.sd, &sdh);
    if (sdh) { IMFMediaTypeHandler_SetCurrentMediaType(sdh, mt); IMFMediaTypeHandler_Release(sdh); }
    MFCreatePresentationDescriptor(1, &src.st.sd, &src.pd);
    IMFPresentationDescriptor_SelectStream(src.pd, 0);

    GrabCb gcb;
    memset(&gcb, 0, sizeof(gcb));
    gcb.iface.lpVtbl = &g_gcb_vtbl;
    gcb.ref = 1;
    IMFActivate *sact = NULL;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    MFCreateSampleGrabberSinkActivate(mt, &gcb.iface, &sact);
    if (sact) {
        IMFActivate_SetUINT32(sact, &kMF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
        IMFActivate_ActivateObject(sact, &IID_IMFMediaSink, (void **)&sink);
        if (sink) IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
    }

    {
        RaiseUnk ru = { { &g_ru_vtbl }, 1, 1 };
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL, *tn = NULL, *on = NULL;
        IMFTopoLoader *tl = NULL;
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&src.iface);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)src.pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)src.st.sd);
        MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &tn);
        IMFTopologyNode_SetObject(tn, &ru.iface);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetObject(on, (IUnknown *)ss);
        IMFTopology_AddNode(topo, sn);
        IMFTopology_AddNode(topo, tn);
        IMFTopology_AddNode(topo, on);
        IMFTopologyNode_ConnectOutput(sn, 0, tn, 0);
        IMFTopologyNode_ConnectOutput(tn, 0, on, 0);
        MFCreateTopoLoader(&tl);
        LoadCtx lc = { tl, topo, NULL };
        CHECK(unwinds(topo_load_fn, &lc), "mfsession get_node_transform SEH caught");
        if (lc.out_t) IMFTopology_Release(lc.out_t);
        IMFTopoLoader_Release(tl);
        IMFTopologyNode_Release(sn);
        IMFTopologyNode_Release(tn);
        IMFTopologyNode_Release(on);
        IMFTopology_Release(topo);
        CHECK(ru.ref == 1, "mfsession get_node_transform no ref leak on SEH (ref=%ld)", (long)ru.ref);
    }

    /* 3b: MF_E_TRANSFORM_STREAM_CHANGE with truncated IMFMediaType at avail[0] */
    {
        TruncMT trunc = { g_tmt_vtbl, 1, 0 };
        ScMft mft;
        memset(&mft, 0, sizeof(mft));
        mft.iface.lpVtbl = &g_sm_vtbl;
        mft.ref = 1;
        mft.real_mt = mt;
        mft.trunc_mt = &trunc;

        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL, *tn = NULL, *on = NULL;
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&src.iface);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)src.pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)src.st.sd);
        MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &tn);
        IMFTopologyNode_SetObject(tn, (IUnknown *)&mft.iface);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetObject(on, (IUnknown *)ss);
        IMFTopology_AddNode(topo, sn);
        IMFTopology_AddNode(topo, tn);
        IMFTopology_AddNode(topo, on);
        IMFTopologyNode_ConnectOutput(sn, 0, tn, 0);
        IMFTopologyNode_ConnectOutput(tn, 0, on, 0);

        IMFMediaSession *sess = NULL;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, 0, topo);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        DWORD dl = GetTickCount() + 2000;
        while ((LONG)(dl - GetTickCount()) > 0 && !mft.set_ok) Sleep(5);
        CHECK(mft.fired_change == 1 && mft.set_ok == 1, "mfsession stream change recovered past truncated MT (fired=%d set=%d)", mft.fired_change, mft.set_ok);
        CHECK(trunc.rel_calls >= 1 && trunc.ref == 1, "mfsession truncated MT released cleanly (rel=%ld ref=%ld)", (long)trunc.rel_calls, (long)trunc.ref);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopologyNode_Release(sn);
        IMFTopologyNode_Release(tn);
        IMFTopologyNode_Release(on);
        IMFTopology_Release(topo);
    }

    if (ss) IMFStreamSink_Release(ss);
    if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
    if (sact) IMFActivate_Release(sact);
    IMFMediaSource_Shutdown(&src.iface);
    IMFPresentationDescriptor_Release(src.pd);
    IMFStreamDescriptor_Release(src.st.sd);
    IMFMediaEventQueue_Release(src.st.q);
    IMFMediaEventQueue_Release(src.q);
    IMFMediaType_Release(mt);
}

/* ============================================================================
 * 4. P1 wininet.cpp: HANDLE_CREATED / HANDLE_CLOSING SEH unwind
 * ============================================================================ */
static volatile int g_inet_raise_on = 0; /* 60 or 70 */
static HINTERNET g_inet_last_created = NULL;
static volatile LONG g_inet_cb_hits = 0;

static void CALLBACK inet_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx;
    InterlockedIncrement(&g_inet_cb_hits);
    if (status == INTERNET_STATUS_HANDLE_CREATED && info && len >= sizeof(HINTERNET))
        g_inet_last_created = *(HINTERNET *)info;
    if ((int)status == g_inet_raise_on)
        raise_it();
}

typedef struct { HINTERNET h; int kind; } InetCall;
static void inet_call_fn(void *arg)
{
    InetCall *c = (InetCall *)arg;
    if (c->kind == 1) InternetConnectA(c->h, "127.0.0.1", 80, "user", "SuperSecretPass123!", INTERNET_SERVICE_HTTP, 0, 1);
    else if (c->kind == 2) InternetConnectW(c->h, L"127.0.0.1", 80, L"user", L"SuperSecretPass123!", INTERNET_SERVICE_HTTP, 0, 1);
    else if (c->kind == 3) HttpOpenRequestA(c->h, "GET", "/", NULL, NULL, NULL, 0, 1);
    else if (c->kind == 4) InternetCloseHandle(c->h);
}

static void test_wininet_seh_unwind(void)
{
    HINTERNET ses = InternetOpenA("h23test", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "wininet InternetOpenA");
    if (!ses) return;
    InternetSetStatusCallbackA(ses, inet_cb);

    /* 4a: InternetConnectA & W HANDLE_CREATED SEH unwind (pws already wiped before callback) */
    g_inet_raise_on = INTERNET_STATUS_HANDLE_CREATED;
    g_inet_last_created = NULL;
    InetCall c1 = { ses, 1 };
    CHECK(unwinds(inet_call_fn, &c1) && g_inet_last_created != NULL, "wininet ConnectA HANDLE_CREATED SEH");
    HINTERNET hc1 = g_inet_last_created;
    g_inet_raise_on = 0;
    if (hc1) CHECK(InternetCloseHandle(hc1), "wininet close hc1 after SEH");

    g_inet_raise_on = INTERNET_STATUS_HANDLE_CREATED;
    g_inet_last_created = NULL;
    InetCall c2 = { ses, 2 };
    CHECK(unwinds(inet_call_fn, &c2) && g_inet_last_created != NULL, "wininet ConnectW HANDLE_CREATED SEH");
    HINTERNET hc2 = g_inet_last_created;
    g_inet_raise_on = 0;

    /* 4b: HttpOpenRequestA HANDLE_CREATED SEH unwind */
    if (hc2) {
        g_inet_raise_on = INTERNET_STATUS_HANDLE_CREATED;
        g_inet_last_created = NULL;
        InetCall c3 = { hc2, 3 };
        CHECK(unwinds(inet_call_fn, &c3) && g_inet_last_created != NULL, "wininet HttpOpenRequestA HANDLE_CREATED SEH");
        g_inet_raise_on = 0;
    }

    /* 4c: Parent+child InternetCloseHandle with HANDLE_CLOSING SEH unwind */
    g_inet_raise_on = INTERNET_STATUS_HANDLE_CLOSING;
    InetCall c4 = { ses, 4 };
    CHECK(unwinds(inet_call_fn, &c4), "wininet parent+child HANDLE_CLOSING SEH");
    g_inet_raise_on = 0;
    CHECK(!InternetCloseHandle(ses), "wininet session already detached after HANDLE_CLOSING SEH");
    if (hc2) InternetCloseHandle(hc2);
}

/* ============================================================================
 * 5. P1 mf_ext_asf.cpp: AsfStreamSelector probes + AsfSink::drain SEH unwind
 * ============================================================================ */
typedef struct AsfSelVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *);
    HRESULT (WINAPI *GetOutputCount)(void *, DWORD *);
    HRESULT (WINAPI *GetOutputStreamCount)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamNumbers)(void *, DWORD, WORD *);
    HRESULT (WINAPI *GetOutputFromStream)(void *, WORD, DWORD *);
    HRESULT (WINAPI *GetOutputOverride)(void *, DWORD, int *);
    HRESULT (WINAPI *SetOutputOverride)(void *, DWORD, int);
    HRESULT (WINAPI *GetOutputMutexCount)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputMutex)(void *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *SetOutputMutexSelection)(void *, DWORD, DWORD, WORD);
    HRESULT (WINAPI *GetBandwidthStepCount)(void *, DWORD *);
    HRESULT (WINAPI *GetBandwidthStep)(void *, DWORD, DWORD *, WORD *, int *);
    HRESULT (WINAPI *BitrateToStepNumber)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetStreamSelectorFlags)(void *, DWORD);
} AsfSelVtbl;
typedef struct AsfSel { AsfSelVtbl *lpVtbl; } AsfSel;

static const GUID kIID_IMFASFContentInfo = { 0xb1dca5cd, 0xd5da, 0x4451, { 0x8e, 0x9e, 0xdb, 0x5c, 0x59, 0x91, 0x4e, 0xad } };
typedef struct AsfCiVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetHeaderSize)(void *, IMFMediaBuffer *, QWORD *);
    HRESULT (WINAPI *ParseHeader)(void *, IMFMediaBuffer *, QWORD);
    HRESULT (WINAPI *GenerateHeader)(void *, IMFMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetProfile)(void *, void **);
    HRESULT (WINAPI *SetProfile)(void *, void *);
} AsfCiVtbl;
typedef struct AsfCi { AsfCiVtbl *lpVtbl; } AsfCi;

typedef struct AsfProfVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *attrs[30];
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *);
    HRESULT (WINAPI *GetStream)(void *, DWORD, WORD *, void **);
    HRESULT (WINAPI *GetStreamByNumber)(void *, WORD, void **);
    HRESULT (WINAPI *SetStream)(void *, void *);
    HRESULT (WINAPI *RemoveStream)(void *, WORD);
    HRESULT (WINAPI *CreateStream)(void *, IMFMediaType *, void **);
} AsfProfVtbl;
typedef struct AsfProf { AsfProfVtbl *lpVtbl; } AsfProf;

typedef struct AsfScVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *attrs[30];
    HRESULT (WINAPI *GetStreamType)(void *, GUID *);
    WORD (WINAPI *GetStreamNumber)(void *);
    HRESULT (WINAPI *SetStreamNumber)(void *, WORD);
} AsfScVtbl;
typedef struct AsfSc { AsfScVtbl *lpVtbl; } AsfSc;

typedef struct RaiseBs {
    IMFByteStream iface;
    LONG ref;
    int raise_write;
} RaiseBs;
static HRESULT WINAPI rbs_qi(IMFByteStream *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) { *o = i; IMFByteStream_AddRef(i); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rbs_add(IMFByteStream *i) { return (ULONG)InterlockedIncrement(&((RaiseBs *)i)->ref); }
static ULONG WINAPI rbs_rel(IMFByteStream *i) { return (ULONG)InterlockedDecrement(&((RaiseBs *)i)->ref); }
static HRESULT WINAPI rbs_caps(IMFByteStream *i, DWORD *c) { (void)i; *c = MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI rbs_glen(IMFByteStream *i, QWORD *l) { (void)i; *l = 0; return S_OK; }
static HRESULT WINAPI rbs_slen(IMFByteStream *i, QWORD l) { (void)i;(void)l; return S_OK; }
static HRESULT WINAPI rbs_gpos(IMFByteStream *i, QWORD *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI rbs_spos(IMFByteStream *i, QWORD p) { (void)i;(void)p; return S_OK; }
static HRESULT WINAPI rbs_eof(IMFByteStream *i, BOOL *e) { (void)i; *e = FALSE; return S_OK; }
static HRESULT WINAPI rbs_read(IMFByteStream *i, BYTE *b, ULONG c, ULONG *r) { (void)i;(void)b;(void)c; *r = 0; return S_OK; }
static HRESULT WINAPI rbs_bread(IMFByteStream *i, BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *s) { (void)i;(void)b;(void)c;(void)cb;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI rbs_eread(IMFByteStream *i, IMFAsyncResult *r, ULONG *c) { (void)i;(void)r;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI rbs_write(IMFByteStream *i, const BYTE *b, ULONG c, ULONG *w)
{
    RaiseBs *r = (RaiseBs *)i; (void)b;
    if (r->raise_write) raise_it();
    if (w) *w = c;
    return S_OK;
}
static HRESULT WINAPI rbs_bwrite(IMFByteStream *i, const BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *s) { (void)i;(void)b;(void)c;(void)cb;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI rbs_ewrite(IMFByteStream *i, IMFAsyncResult *r, ULONG *c) { (void)i;(void)r;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI rbs_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)i;(void)o;(void)off;(void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI rbs_flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI rbs_close(IMFByteStream *i) { (void)i; return S_OK; }
static IMFByteStreamVtbl g_rbs_vtbl = {
    rbs_qi, rbs_add, rbs_rel, rbs_caps, rbs_glen, rbs_slen, rbs_gpos, rbs_spos,
    rbs_eof, rbs_read, rbs_bread, rbs_eread, rbs_write, rbs_bwrite, rbs_ewrite,
    rbs_seek, rbs_flush, rbs_close
};

static void asf_fin_fn(void *arg)
{
    IMFFinalizableMediaSink *fin = (IMFFinalizableMediaSink *)arg;
    IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL);
}

static void test_asf_selector_and_drain(void *bad)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary mf.dll");
    if (!hmf) return;
    HRESULT (WINAPI *pCreateProf)(void **) = (HRESULT (WINAPI *)(void **))GetProcAddress(hmf, "MFCreateASFProfile");
    HRESULT (WINAPI *pCreateSel)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))GetProcAddress(hmf, "MFCreateASFStreamSelector");
    HRESULT (WINAPI *pCreateSink)(IMFByteStream *, IMFMediaSink **) = (HRESULT (WINAPI *)(IMFByteStream *, IMFMediaSink **))GetProcAddress(hmf, "MFCreateASFMediaSink");
    CHECK(pCreateProf && pCreateSel && pCreateSink, "asf exports found");
    if (!pCreateProf || !pCreateSel || !pCreateSink) return;

    IMFMediaType *mt = make_pcm_mt();
    IMFMediaType_SetUINT32(mt, &MF_MT_AVG_BITRATE, 64000);
    AsfProf *prof = NULL;
    CHECK(SUCCEEDED(pCreateProf((void **)&prof)) && prof, "MFCreateASFProfile");
    if (prof) {
        AsfSc *sc = NULL;
        CHECK(SUCCEEDED(prof->lpVtbl->CreateStream(prof, mt, (void **)&sc)) && sc, "ASF CreateStream");
        if (sc) {
            sc->lpVtbl->SetStreamNumber(sc, 1);
            prof->lpVtbl->SetStream(prof, sc);
            sc->lpVtbl->Release(sc);
        }
        AsfSel *sel = NULL;
        CHECK(SUCCEEDED(pCreateSel(prof, (void **)&sel)) && sel, "MFCreateASFStreamSelector");
        if (sel) {
            CHECK(sel->lpVtbl->GetStreamCount(sel, (DWORD *)bad) == E_POINTER, "sel GetStreamCount bad");
            CHECK(sel->lpVtbl->GetOutputCount(sel, (DWORD *)bad) == E_POINTER, "sel GetOutputCount bad");
            CHECK(sel->lpVtbl->GetOutputStreamCount(sel, 0, (DWORD *)bad) == E_POINTER, "sel GetOutputStreamCount bad");
            CHECK(sel->lpVtbl->GetOutputOverride(sel, 0, (int *)bad) == E_POINTER, "sel GetOutputOverride bad");
            CHECK(sel->lpVtbl->GetOutputMutexCount(sel, 0, (DWORD *)bad) == E_POINTER, "sel GetOutputMutexCount bad");
            CHECK(sel->lpVtbl->GetBandwidthStepCount(sel, (DWORD *)bad) == E_POINTER, "sel GetBandwidthStepCount bad");
            CHECK(sel->lpVtbl->GetBandwidthStep(sel, 0, (DWORD *)bad, NULL, NULL) == E_POINTER, "sel GetBandwidthStep bad br");
            DWORD br = 0, cnt = 0, step = 99;
            CHECK(sel->lpVtbl->GetBandwidthStep(sel, 0, &br, (WORD *)bad, NULL) == E_INVALIDARG && br == 0, "sel GetBandwidthStep bad nums");
            CHECK(sel->lpVtbl->GetBandwidthStep(sel, 0, &br, NULL, (int *)bad) == E_INVALIDARG && br == 0, "sel GetBandwidthStep bad sels");
            CHECK(sel->lpVtbl->BitrateToStepNumber(sel, 64000, (DWORD *)bad) == E_POINTER, "sel BitrateToStepNumber bad");
            CHECK(sel->lpVtbl->GetStreamCount(sel, &cnt) == S_OK && cnt == 1, "sel GetStreamCount==1");
            WORD nums[1] = {0}; int sels[1] = {-1};
            CHECK(sel->lpVtbl->GetBandwidthStep(sel, 0, &br, nums, sels) == S_OK && br == 64000 && nums[0] == 1, "sel GetBandwidthStep ok");
            CHECK(sel->lpVtbl->BitrateToStepNumber(sel, 64000, &step) == S_OK && step == 0, "sel BitrateToStepNumber ok");
            sel->lpVtbl->Release(sel);
        }

        /* AsfSink::drain SEH unwind in bs->Write */
        RaiseBs bs = { { &g_rbs_vtbl }, 1, 1 };
        IMFMediaSink *sink = NULL;
        HRESULT hr = pCreateSink(&bs.iface, &sink);
        CHECK(SUCCEEDED(hr) && sink, "MFCreateASFMediaSink hr=0x%lx", (unsigned long)hr);
        if (sink) {
            AsfCi *ci = NULL;
            hr = IMFMediaSink_QueryInterface(sink, &kIID_IMFASFContentInfo, (void **)&ci);
            CHECK(SUCCEEDED(hr) && ci, "ASF QI IMFASFContentInfo hr=0x%lx", (unsigned long)hr);
            if (ci) {
                CHECK(SUCCEEDED(ci->lpVtbl->SetProfile(ci, prof)), "ASF SetProfile");
                ci->lpVtbl->Release(ci);
            }
            IMFFinalizableMediaSink *fin = NULL;
            hr = IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin);
            CHECK(SUCCEEDED(hr) && fin, "ASF QI IMFFinalizableMediaSink");
            if (fin) {
                CHECK(unwinds(asf_fin_fn, fin), "AsfSink::drain write_all SEH caught");
                IMFFinalizableMediaSink_Release(fin);
            }
            bs.raise_write = 0;
            CHECK(SUCCEEDED(IMFMediaSink_Shutdown(sink)), "AsfSink Shutdown after drain SEH");
            IMFMediaSink_Release(sink);
        }
        prof->lpVtbl->Release(prof);
    }
    IMFMediaType_Release(mt);
}

/* ============================================================================
 * 6. P1 wmvcore.cpp: ProfileManager probes/SaveProfile + Writer BeginWriting SEH
 * ============================================================================ */
static const GUID kIID_IWMProfileManager2 = { 0x7a924e51, 0x73c1, 0x494d, { 0x80, 0x19, 0x23, 0xd3, 0x7e, 0xd9, 0xb8, 0x9a } };
static const GUID kIID_IWMProfile3        = { 0x00ef96cc, 0xa461, 0x4546, { 0x8b, 0xcd, 0xc9, 0xa2, 0x8f, 0x0e, 0x06, 0xf5 } };

typedef struct WmPmVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateEmptyProfile)(void *, int, void **);
    HRESULT (WINAPI *LoadProfileByID)(void *, REFGUID, void **);
    HRESULT (WINAPI *LoadProfileByData)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *SaveProfile)(void *, void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetSystemProfileCount)(void *, DWORD *);
    HRESULT (WINAPI *LoadSystemProfile)(void *, DWORD, void **);
    HRESULT (WINAPI *GetSystemProfileVersion)(void *, int *);
    HRESULT (WINAPI *SetSystemProfileVersion)(void *, int);
} WmPmVtbl;
typedef struct WmPm { WmPmVtbl *lpVtbl; } WmPm;

typedef struct WmWrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProfileByID)(void *, REFGUID);
    HRESULT (WINAPI *SetProfile)(void *, void *);
    HRESULT (WINAPI *SetOutputFilename)(void *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(void *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(void *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(void *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(void *);
    HRESULT (WINAPI *EndWriting)(void *);
} WmWrVtbl;
typedef struct WmWr { WmWrVtbl *lpVtbl; } WmWr;

typedef struct TruncObj { void *vtbl; LONG ref; LONG rels; } TruncObj;
static HRESULT WINAPI to_qi(void *i, REFIID iid, void **o) { (void)i;(void)iid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI to_add(void *i) { return (ULONG)InterlockedIncrement(&((TruncObj *)i)->ref); }
static ULONG WINAPI to_rel(void *i) { TruncObj *t = (TruncObj *)i; InterlockedIncrement(&t->rels); return (ULONG)InterlockedDecrement(&t->ref); }
static void *g_to_vtbl[25] = { (void *)to_qi, (void *)to_add, (void *)to_rel };

typedef struct MockWmProf {
    void *vtbl;
    LONG ref;
    TruncObj *p3;
    TruncObj *sc;
    int raise_desc;
    int raise_stream;
} MockWmProf;

static HRESULT WINAPI mp_qi(void *i, REFIID iid, void **o)
{
    MockWmProf *m = (MockWmProf *)i;
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IWMProfile3) && m->p3) {
        InterlockedIncrement(&m->p3->ref);
        *o = m->p3;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_add(void *i) { return (ULONG)InterlockedIncrement(&((MockWmProf *)i)->ref); }
static ULONG WINAPI mp_rel(void *i) { return (ULONG)InterlockedDecrement(&((MockWmProf *)i)->ref); }
static HRESULT WINAPI mp_ver(void *i, int *v) { (void)i; *v = 0x90000; return S_OK; }
static HRESULT WINAPI mp_name(void *i, WCHAR *b, DWORD *l)
{
    (void)i;
    if (!b) { *l = 3; return S_OK; }
    memcpy(b, L"nm", 6); *l = 3; return S_OK;
}
static HRESULT WINAPI mp_desc(void *i, WCHAR *b, DWORD *l)
{
    MockWmProf *m = (MockWmProf *)i;
    if (m->raise_desc) raise_it();
    if (!b) { *l = 2; return S_OK; }
    memcpy(b, L"d", 4); *l = 2; return S_OK;
}
static HRESULT WINAPI mp_scnt(void *i, DWORD *c) { (void)i; *c = 1; return S_OK; }
static HRESULT WINAPI mp_getstr(void *i, DWORD idx, void **out)
{
    MockWmProf *m = (MockWmProf *)i; (void)idx;
    if (m->raise_stream) raise_it();
    if (m->sc) { InterlockedIncrement(&m->sc->ref); *out = m->sc; return S_OK; }
    *out = NULL; return E_FAIL;
}
static HRESULT WINAPI mp_stub(void *i) { (void)i; return E_NOTIMPL; }
static void *g_mp_vtbl[21] = {
    (void *)mp_qi, (void *)mp_add, (void *)mp_rel,
    (void *)mp_ver, (void *)mp_name, (void *)mp_stub, (void *)mp_desc, (void *)mp_stub,
    (void *)mp_scnt, (void *)mp_getstr, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub
};

typedef struct { WmPm *pm; void *prof; } SaveCtx;
static void save_prof_fn(void *arg) { SaveCtx *c = (SaveCtx *)arg; DWORD n = 0; c->pm->lpVtbl->SaveProfile(c->pm, c->prof, NULL, &n); }
static void begin_wr_fn(void *arg) { WmWr *w = (WmWr *)arg; w->lpVtbl->BeginWriting(w); }

static void test_wmvcore_probes_and_unwind(void *bad)
{
    HMODULE hw = LoadLibraryA("wmvcore.dll");
    CHECK(hw != NULL, "LoadLibrary wmvcore.dll");
    if (!hw) return;
    HRESULT (WINAPI *pCreatePM)(void **) = (HRESULT (WINAPI *)(void **))GetProcAddress(hw, "WMCreateProfileManager");
    HRESULT (WINAPI *pCreateWr)(IUnknown *, void **) = (HRESULT (WINAPI *)(IUnknown *, void **))GetProcAddress(hw, "WMCreateWriter");
    CHECK(pCreatePM && pCreateWr, "wmvcore exports found");
    if (!pCreatePM || !pCreateWr) return;

    WmPm *pm = NULL;
    CHECK(SUCCEEDED(pCreatePM((void **)&pm)) && pm, "WMCreateProfileManager");
    if (pm) {
        CHECK(pm->lpVtbl->GetSystemProfileCount(pm, (DWORD *)bad) == E_INVALIDARG, "GetSystemProfileCount bad out");
        CHECK(pm->lpVtbl->LoadSystemProfile(pm, 0, (void **)bad) == E_POINTER, "LoadSystemProfile bad out");
        WmPm *pm2 = NULL;
        if (SUCCEEDED(pm->lpVtbl->QueryInterface(pm, &kIID_IWMProfileManager2, (void **)&pm2)) && pm2) {
            CHECK(pm2->lpVtbl->GetSystemProfileVersion(pm2, (int *)bad) == E_POINTER, "GetSystemProfileVersion bad out");
            pm2->lpVtbl->Release(pm2);
        }

        TruncObj tp3 = { g_to_vtbl, 1, 0 };
        TruncObj tsc = { g_to_vtbl, 1, 0 };
        MockWmProf mp = { g_mp_vtbl, 1, &tp3, &tsc, 0, 0 };
        DWORD len = 0;
        HRESULT hr = pm->lpVtbl->SaveProfile(pm, &mp, NULL, &len);
        CHECK(SUCCEEDED(hr) && len > 0, "SaveProfile with truncated p3/sc hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)len);
        CHECK(tp3.rels == 1 && tp3.ref == 1, "SaveProfile released truncated p3 (rels=%ld ref=%ld)", (long)tp3.rels, (long)tp3.ref);
        CHECK(tsc.rels == 1 && tsc.ref == 1, "SaveProfile released truncated sc (rels=%ld ref=%ld)", (long)tsc.rels, (long)tsc.ref);

        mp.raise_desc = 1;
        SaveCtx sc = { pm, &mp };
        CHECK(unwinds(save_prof_fn, &sc), "SaveProfile SEH unwind caught");
        pm->lpVtbl->Release(pm);
    }

    WmWr *wr = NULL;
    CHECK(SUCCEEDED(pCreateWr(NULL, (void **)&wr)) && wr, "WMCreateWriter");
    if (wr) {
        MockWmProf mp = { g_mp_vtbl, 1, NULL, NULL, 0, 1 };
        CHECK(SUCCEEDED(wr->lpVtbl->SetProfile(wr, &mp)), "Writer SetProfile");
        CHECK(unwinds(begin_wr_fn, wr), "Writer BeginWriting SEH unwind caught");
        mp.raise_stream = 0;
        HRESULT hr = wr->lpVtbl->BeginWriting(wr);
        CHECK(SUCCEEDED(hr), "Writer BeginWriting retry after SEH hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) CHECK(SUCCEEDED(wr->lpVtbl->EndWriting(wr)), "Writer EndWriting");
        wr->lpVtbl->Release(wr);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (bad) {
        test_mfsinks_terminate_render();
        test_msxml_doc_lock_and_probes(bad);
        test_mfsession_probes_and_unwind();
        test_wininet_seh_unwind();
        test_asf_selector_and_drain(bad);
        test_wmvcore_probes_and_unwind(bad);
        VirtualFree(bad, 0, MEM_RELEASE);
    }
    MFShutdown();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H23_S5_REM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    puts("TEST_H23_S5_REM_1440 OK");
    return 0;
}
