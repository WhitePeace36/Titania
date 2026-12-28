/*
 * Bug Hunt 29 regression test for urlmon & hnetcfg:
 *   - H29-NSRS-01 (P0): BindProtocolObj::Start/StartEx/start_internal and
 *     BindProtocolObj::Continue/continue_inner pin `this` across guest COM
 *     AppCalls so reentrant Release() of the caller's last ref never UAFs.
 *   - H29-NSRS-03 #2 (P1): BindProtocolObj SEH unwind safety across Start,
 *     Continue (raw + aggregated iu), try_install_mime_filter /
 *     handle_sink_progress, call_outer_report_data (pending result flush),
 *     and handle_sink_result (non-redirect & redirect teardown).
 *   - H29-NSRS-03 #4 (P1): hnetcfg SEH unwind safety for INetFwRules::Add
 *     (RuleData + INetFwRule2/3), INetFwProducts::Register (ProductEntry),
 *     and siblings INetFwOpenPorts::Add / INetFwAuthorizedApplications::Add.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <netfw.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0002940u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node { volatile DWORD code; };

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* =========================================================================
 * Part 1: urlmon BindProtocolObj tests (H29-NSRS-01 + H29-NSRS-03 #2)
 * ========================================================================= */

typedef enum {
    MODE_NORMAL = 0,
    MODE_START_RELEASE_BP_FAIL,
    MODE_START_RELEASE_BP_OK,
    MODE_START_THROW,
    MODE_CONTINUE_RELEASE_BP,
    MODE_CONTINUE_THROW,
    MODE_AGG_CONTINUE_RELEASE_BP,
    MODE_AGG_CONTINUE_THROW,
    MODE_DEFERRED_RESULT_THROW,
    MODE_DEFERRED_RESULT_RELEASE_BP,
    MODE_NONREDIR_RESULT_THROW,
    MODE_MIME_QI_THROW,
    MODE_REDIR_FILTER_REL_THROW
} TestMode;

static TestMode g_mode = MODE_NORMAL;
static IInternetProtocol *g_bp_to_release = NULL;
static IInternetProtocolSink *g_inner_sink = NULL;
static PROTOCOLDATA *g_switch_pd = NULL;
static int g_start_calls = 0;
static int g_continue_calls = 0;
static int g_outer_report_result_calls = 0;
static int g_bp_released_in_cb = 0;

/* --- Outer BindInfo --- */
typedef struct {
    IInternetBindInfo iface;
    LONG refs;
} OuterBI;

static HRESULT WINAPI OBI_QI(IInternetBindInfo *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetBindInfo)) {
        *ppv = iface;
        IInternetBindInfo_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI OBI_AddRef(IInternetBindInfo *iface) { return (ULONG)InterlockedIncrement(&((OuterBI *)iface)->refs); }
static ULONG WINAPI OBI_Release(IInternetBindInfo *iface) { return (ULONG)InterlockedDecrement(&((OuterBI *)iface)->refs); }
static HRESULT WINAPI OBI_GetBindInfo(IInternetBindInfo *iface, DWORD *grf, BINDINFO *bi)
{
    (void)iface;
    if (grf) *grf = 0;
    if (bi) bi->dwOptions = 0;
    return S_OK;
}
static HRESULT WINAPI OBI_GetBindString(IInternetBindInfo *iface, ULONG type, LPOLESTR *pp, ULONG c, ULONG *pf)
{
    (void)iface; (void)type; (void)pp; (void)c;
    if (pf) *pf = 0;
    return E_NOTIMPL;
}
static const IInternetBindInfoVtbl kOuterBIVtbl = {
    OBI_QI, OBI_AddRef, OBI_Release, OBI_GetBindInfo, OBI_GetBindString
};

/* --- Outer Sink --- */
typedef struct {
    IInternetProtocolSink iface;
    LONG refs;
} OuterSink;

static HRESULT WINAPI OS_QI(IInternetProtocolSink *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolSink)) {
        *ppv = iface;
        IInternetProtocolSink_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI OS_AddRef(IInternetProtocolSink *iface) { return (ULONG)InterlockedIncrement(&((OuterSink *)iface)->refs); }
static ULONG WINAPI OS_Release(IInternetProtocolSink *iface) { return (ULONG)InterlockedDecrement(&((OuterSink *)iface)->refs); }
static HRESULT WINAPI OS_Switch(IInternetProtocolSink *iface, PROTOCOLDATA *pd)
{
    (void)iface;
    g_switch_pd = pd;
    return S_OK;
}
static HRESULT WINAPI OS_ReportProgress(IInternetProtocolSink *iface, ULONG code, LPCWSTR text)
{
    (void)iface; (void)code; (void)text;
    return S_OK;
}
static HRESULT WINAPI OS_ReportData(IInternetProtocolSink *iface, DWORD bscf, ULONG prog, ULONG maxp)
{
    (void)iface; (void)bscf; (void)prog; (void)maxp;
    if ((g_mode == MODE_DEFERRED_RESULT_THROW || g_mode == MODE_DEFERRED_RESULT_RELEASE_BP) && g_inner_sink) {
        /* Queue a pending ReportResult with a >SSO string while inside ReportData */
        IInternetProtocolSink_ReportResult(g_inner_sink, S_OK, 0,
            L"h29_long_pending_result_string_exceeding_sso_0123456789abcdef");
        if (g_mode == MODE_DEFERRED_RESULT_RELEASE_BP && g_bp_to_release && !g_bp_released_in_cb) {
            IInternetProtocol *bp = g_bp_to_release;
            g_bp_to_release = NULL;
            g_bp_released_in_cb = 1;
            IInternetProtocol_Release(bp);
        }
    }
    return S_OK;
}
static HRESULT WINAPI OS_ReportResult(IInternetProtocolSink *iface, HRESULT hr, DWORD err, LPCWSTR res)
{
    (void)iface; (void)hr; (void)err; (void)res;
    g_outer_report_result_calls++;
    if (g_mode == MODE_DEFERRED_RESULT_THROW || g_mode == MODE_NONREDIR_RESULT_THROW)
        RaiseException(TEST_EXC, 0, 0, NULL);
    return S_OK;
}
static const IInternetProtocolSinkVtbl kOuterSinkVtbl = {
    OS_QI, OS_AddRef, OS_Release, OS_Switch, OS_ReportProgress, OS_ReportData, OS_ReportResult
};

/* --- Inner Protocol (supports both non-aggregated and COM-aggregated) --- */
typedef struct InnerProto {
    IUnknown unk_iface;        /* non-delegating IUnknown for aggregation */
    IInternetProtocol proto;   /* IInternetProtocol */
    IUnknown *outer;
    LONG refs;
    int is_filter;
    int throw_on_rel;
} InnerProto;

static InnerProto *proto_from_iface(IInternetProtocol *p)
{
    return (InnerProto *)((char *)p - offsetof(InnerProto, proto));
}

static HRESULT WINAPI IP_Unk_QI(IUnknown *iface, REFIID riid, void **ppv)
{
    InnerProto *self = (InnerProto *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = &self->unk_iface;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IInternetProtocol) || IsEqualIID(riid, &IID_IInternetProtocolRoot)) {
        *ppv = &self->proto;
        if (self->outer) IUnknown_AddRef(self->outer);
        else InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI IP_Unk_AddRef(IUnknown *iface)
{
    InnerProto *self = (InnerProto *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI IP_Unk_Release(IUnknown *iface)
{
    InnerProto *self = (InnerProto *)iface;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static const IUnknownVtbl kInnerUnkVtbl = { IP_Unk_QI, IP_Unk_AddRef, IP_Unk_Release };

static HRESULT WINAPI IP_QI(IInternetProtocol *iface, REFIID riid, void **ppv)
{
    InnerProto *self = proto_from_iface(iface);
    if (!ppv) return E_POINTER;
    if (self->is_filter && g_mode == MODE_MIME_QI_THROW && IsEqualIID(riid, &IID_IInternetProtocolSink))
        RaiseException(TEST_EXC, 0, 0, NULL);
    if (self->outer) return IUnknown_QueryInterface(self->outer, riid, ppv);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocol) ||
        IsEqualIID(riid, &IID_IInternetProtocolRoot)) {
        *ppv = iface;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI IP_AddRef(IInternetProtocol *iface)
{
    InnerProto *self = proto_from_iface(iface);
    if (self->outer) return IUnknown_AddRef(self->outer);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI IP_Release(IInternetProtocol *iface)
{
    InnerProto *self = proto_from_iface(iface);
    if (self->outer) return IUnknown_Release(self->outer);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_rel && r == 1) {
        self->throw_on_rel = 0;
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI IP_Start(IInternetProtocol *iface, LPCWSTR url, IInternetProtocolSink *sink,
                               IInternetBindInfo *bi, DWORD grf, HANDLE_PTR rsv)
{
    InnerProto *self = proto_from_iface(iface);
    (void)url; (void)bi; (void)grf; (void)rsv;
    g_start_calls++;
    if (self->is_filter) return S_OK;
    g_inner_sink = sink;

    if (g_mode == MODE_START_RELEASE_BP_FAIL) {
        if (g_bp_to_release) {
            IInternetProtocol *bp = g_bp_to_release;
            g_bp_to_release = NULL;
            g_bp_released_in_cb = 1;
            IInternetProtocol_Release(bp);
        }
        return E_FAIL;
    }
    if (g_mode == MODE_START_RELEASE_BP_OK) {
        if (g_bp_to_release) {
            IInternetProtocol *bp = g_bp_to_release;
            g_bp_to_release = NULL;
            g_bp_released_in_cb = 1;
            IInternetProtocol_Release(bp);
        }
        return S_OK;
    }
    if (g_mode == MODE_START_THROW) {
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI IP_Continue(IInternetProtocol *iface, PROTOCOLDATA *pd)
{
    (void)iface; (void)pd;
    g_continue_calls++;
    if (g_mode == MODE_CONTINUE_RELEASE_BP || g_mode == MODE_AGG_CONTINUE_RELEASE_BP) {
        if (g_bp_to_release) {
            IInternetProtocol *bp = g_bp_to_release;
            g_bp_to_release = NULL;
            g_bp_released_in_cb = 1;
            IInternetProtocol_Release(bp);
        }
        return S_OK;
    }
    if (g_mode == MODE_CONTINUE_THROW || g_mode == MODE_AGG_CONTINUE_THROW) {
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI IP_Abort(IInternetProtocol *iface, HRESULT hr, DWORD opt) { (void)iface; (void)hr; (void)opt; return S_OK; }
static HRESULT WINAPI IP_Terminate(IInternetProtocol *iface, DWORD opt) { (void)iface; (void)opt; return S_OK; }
static HRESULT WINAPI IP_Suspend(IInternetProtocol *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI IP_Resume(IInternetProtocol *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI IP_Read(IInternetProtocol *iface, void *pv, ULONG cb, ULONG *pr) { (void)iface; (void)pv; (void)cb; if (pr) *pr = 0; return S_FALSE; }
static HRESULT WINAPI IP_Seek(IInternetProtocol *iface, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)iface; (void)m; (void)o; (void)np; return E_NOTIMPL; }
static HRESULT WINAPI IP_LockRequest(IInternetProtocol *iface, DWORD opt) { (void)iface; (void)opt; return S_OK; }
static HRESULT WINAPI IP_UnlockRequest(IInternetProtocol *iface) { (void)iface; return S_OK; }

static const IInternetProtocolVtbl kInnerProtoVtbl = {
    IP_QI, IP_AddRef, IP_Release,
    IP_Start, IP_Continue, IP_Abort, IP_Terminate, IP_Suspend, IP_Resume,
    IP_Read, IP_Seek, IP_LockRequest, IP_UnlockRequest
};

/* --- ClassFactory --- */
typedef struct {
    IClassFactory iface;
    LONG refs;
    InnerProto *target;
    int allow_agg;
} ProtoCF;

static HRESULT WINAPI CF_QI(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = iface;
        IClassFactory_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI CF_AddRef(IClassFactory *iface) { return (ULONG)InterlockedIncrement(&((ProtoCF *)iface)->refs); }
static ULONG WINAPI CF_Release(IClassFactory *iface) { return (ULONG)InterlockedDecrement(&((ProtoCF *)iface)->refs); }
static HRESULT WINAPI CF_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    ProtoCF *cf = (ProtoCF *)iface;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (outer) {
        if (!cf->allow_agg) return CLASS_E_NOAGGREGATION;
        if (!IsEqualIID(riid, &IID_IUnknown)) return E_NOINTERFACE;
        cf->target->outer = outer;
        InterlockedIncrement(&cf->target->refs);
        *ppv = &cf->target->unk_iface;
        return S_OK;
    }
    cf->target->outer = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocol) ||
        IsEqualIID(riid, &IID_IInternetProtocolRoot)) {
        InterlockedIncrement(&cf->target->refs);
        *ppv = &cf->target->proto;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI CF_LockServer(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }
static const IClassFactoryVtbl kCFVtbl = { CF_QI, CF_AddRef, CF_Release, CF_CreateInstance, CF_LockServer };

typedef struct {
    IInternetProtocol *bp;
    IInternetProtocolEx *bpex;
    IUri *uri;
    OuterSink *os;
    OuterBI *obi;
    LPCWSTR url;
    DWORD grf;
    PROTOCOLDATA *pd;
    IInternetProtocolSink *sink;
    ULONG prog_code;
    LPCWSTR prog_text;
    HRESULT res_hr;
    LPCWSTR res_str;
    HRESULT out_hr;
} UrlmonCallArgs;

static void call_bp_start(void *arg)
{
    UrlmonCallArgs *a = (UrlmonCallArgs *)arg;
    a->out_hr = IInternetProtocol_Start(a->bp, a->url, &a->os->iface, &a->obi->iface, a->grf, 0);
}
static void call_bp_continue(void *arg)
{
    UrlmonCallArgs *a = (UrlmonCallArgs *)arg;
    a->out_hr = IInternetProtocol_Continue(a->bp, a->pd);
}
static void call_sink_progress(void *arg)
{
    UrlmonCallArgs *a = (UrlmonCallArgs *)arg;
    a->out_hr = IInternetProtocolSink_ReportProgress(a->sink, a->prog_code, a->prog_text);
}
static void call_sink_data(void *arg)
{
    UrlmonCallArgs *a = (UrlmonCallArgs *)arg;
    a->out_hr = IInternetProtocolSink_ReportData(a->sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 16, 16);
}
static void call_sink_result(void *arg)
{
    UrlmonCallArgs *a = (UrlmonCallArgs *)arg;
    a->out_hr = IInternetProtocolSink_ReportResult(a->sink, a->res_hr, 0, a->res_str);
}

static const CLSID CLSID_H29NS     = { 0x29001440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x00,0x01 } };
static const CLSID CLSID_H29NS_AGG = { 0x29001440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x00,0x02 } };
static const CLSID CLSID_H29MIME   = { 0x29001440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x00,0x03 } };

static void test_urlmon_h29(void)
{
    IInternetSession *sess = NULL;
    HRESULT hr = CoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%lx", (unsigned long)hr);
    if (!sess) return;

    static const WCHAR kLongScheme[]    = L"h29longcustomscheme0123";
    static const WCHAR kLongUrl[]       = L"h29longcustomscheme0123://host.example/very/long/path/exceeding/sso/1234567890";
    static const WCHAR kAggScheme[]     = L"h29aggcustomscheme01234";
    static const WCHAR kAggUrl[]        = L"h29aggcustomscheme01234://host.example/agg/path/0123456789";
    static const WCHAR kLongMime[]      = L"application/x-h29-long-custom-mime-filter-test";

    InnerProto proto = { { &kInnerUnkVtbl }, { &kInnerProtoVtbl }, NULL, 1, 0, 0 };
    InnerProto agg_proto = { { &kInnerUnkVtbl }, { &kInnerProtoVtbl }, NULL, 1, 0, 0 };
    InnerProto filter_proto = { { &kInnerUnkVtbl }, { &kInnerProtoVtbl }, NULL, 1, 1, 0 };
    ProtoCF cf = { { &kCFVtbl }, 1, &proto, 0 };
    ProtoCF agg_cf = { { &kCFVtbl }, 1, &agg_proto, 1 };
    ProtoCF filter_cf = { { &kCFVtbl }, 1, &filter_proto, 0 };
    OuterSink os = { { &kOuterSinkVtbl }, 1 };
    OuterBI obi = { { &kOuterBIVtbl }, 1 };

    hr = IInternetSession_RegisterNameSpace(sess, &cf.iface, &CLSID_H29NS, kLongScheme, 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace non-agg hr=0x%lx", (unsigned long)hr);
    hr = IInternetSession_RegisterNameSpace(sess, &agg_cf.iface, &CLSID_H29NS_AGG, kAggScheme, 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace agg hr=0x%lx", (unsigned long)hr);
    hr = IInternetSession_RegisterMimeFilter(sess, &filter_cf.iface, &CLSID_H29MIME, kLongMime);
    CHECK(hr == S_OK, "RegisterMimeFilter hr=0x%lx", (unsigned long)hr);

    LONG cf_base = cf.refs;
    LONG agg_cf_base = agg_cf.refs;
    LONG filter_cf_base = filter_cf.refs;

    /* 1a. H29-NSRS-01: Reentrant Release() of last ref inside Start() returning E_FAIL */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 1a hr=0x%lx", (unsigned long)hr);
        if (bp) {
            g_mode = MODE_START_RELEASE_BP_FAIL;
            g_bp_to_release = bp;
            g_bp_released_in_cb = 0;
            hr = IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            CHECK(hr == E_FAIL && g_bp_released_in_cb == 1, "Start reentrant Release(FAIL) hr=0x%lx cb=%d",
                  (unsigned long)hr, g_bp_released_in_cb);
            /* bp was already released inside Start; self-pin kept it alive until Start returned */
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1 && cf.refs == cf_base,
                  "1a refcount balance proto=%ld os=%ld obi=%ld cf=%ld/%ld",
                  proto.refs, os.refs, obi.refs, cf.refs, cf_base);
        }
    }

    /* 1b. H29-NSRS-01: Reentrant Release() of last ref inside StartEx() returning S_OK */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 1b hr=0x%lx", (unsigned long)hr);
        if (bp) {
            IInternetProtocolEx *bpex = NULL;
            hr = IInternetProtocol_QueryInterface(bp, &IID_IInternetProtocolEx, (void **)&bpex);
            CHECK(hr == S_OK && bpex != NULL, "QI IInternetProtocolEx hr=0x%lx", (unsigned long)hr);
            IInternetProtocol_Release(bp);
            IUri *uri = NULL;
            CreateUri(kLongUrl, 0, 0, &uri);
            CHECK(uri != NULL, "CreateUri 1b");
            if (bpex && uri) {
                g_mode = MODE_START_RELEASE_BP_OK;
                g_bp_to_release = (IInternetProtocol *)bpex;
                g_bp_released_in_cb = 0;
                hr = IInternetProtocolEx_StartEx(bpex, uri, &os.iface, &obi.iface, 0, 0);
                CHECK(hr == S_OK && g_bp_released_in_cb == 1, "StartEx reentrant Release(OK) hr=0x%lx cb=%d",
                      (unsigned long)hr, g_bp_released_in_cb);
                CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1,
                      "1b refcount balance proto=%ld os=%ld obi=%ld", proto.refs, os.refs, obi.refs);
            }
            if (uri) IUri_Release(uri);
        }
    }

    /* 1c. H29-NSRS-01: Reentrant Release() inside Continue() (raw branch + free_switch_copy) */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 1c hr=0x%lx", (unsigned long)hr);
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            g_switch_pd = NULL;
            hr = IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            CHECK(hr == S_OK && g_inner_sink != NULL, "1c Start");
            char payload[32] = "h29_switch_copy_payload";
            PROTOCOLDATA pd = { 0, 0x1234, payload, sizeof(payload) };
            hr = IInternetProtocolSink_Switch(g_inner_sink, &pd);
            CHECK(hr == S_OK && g_switch_pd != NULL && g_switch_pd != &pd, "1c Switch created copy");

            g_mode = MODE_CONTINUE_RELEASE_BP;
            g_bp_to_release = bp;
            g_bp_released_in_cb = 0;
            hr = IInternetProtocol_Continue(bp, g_switch_pd);
            CHECK(hr == S_OK && g_bp_released_in_cb == 1, "1c Continue(raw) reentrant Release hr=0x%lx cb=%d",
                  (unsigned long)hr, g_bp_released_in_cb);
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1,
                  "1c refcount balance proto=%ld os=%ld obi=%ld", proto.refs, os.refs, obi.refs);
        }
    }

    /* 1d. H29-NSRS-01: Reentrant Release() inside Continue() (aggregated iu branch) */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kAggUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 1d hr=0x%lx", (unsigned long)hr);
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            hr = IInternetProtocol_Start(bp, kAggUrl, &os.iface, &obi.iface, 0, 0);
            CHECK(hr == S_OK && g_inner_sink != NULL, "1d Start agg");
            /* ReportResult + Terminate releases inner_ while keeping inner_unk_ alive */
            IInternetProtocolSink_ReportResult(g_inner_sink, S_OK, 0, NULL);
            hr = IInternetProtocol_Terminate(bp, 0);
            CHECK(hr == S_OK, "1d Terminate agg hr=0x%lx", (unsigned long)hr);

            g_mode = MODE_AGG_CONTINUE_RELEASE_BP;
            g_bp_to_release = bp;
            g_bp_released_in_cb = 0;
            PROTOCOLDATA pd = { 0, 0x5678, NULL, 0 };
            hr = IInternetProtocol_Continue(bp, &pd);
            CHECK(hr == S_OK && g_bp_released_in_cb == 1, "1d Continue(iu) reentrant Release hr=0x%lx cb=%d",
                  (unsigned long)hr, g_bp_released_in_cb);
            CHECK(agg_proto.refs == 1 && os.refs == 1 && obi.refs == 1 && agg_cf.refs == agg_cf_base,
                  "1d refcount balance agg=%ld os=%ld obi=%ld cf=%ld/%ld",
                  agg_proto.refs, os.refs, obi.refs, agg_cf.refs, agg_cf_base);
        }
    }

    /* 2a. H29-NSRS-03 #2: SEH unwind inside Start() (long scheme + URL) */
    {
        int ok_all = 1;
        for (int i = 0; i < 8; i++) {
            IInternetProtocol *bp = NULL;
            hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
            if (hr != S_OK || !bp) { ok_all = 0; break; }
            g_mode = MODE_START_THROW;
            UrlmonCallArgs a = { 0 };
            a.bp = bp; a.os = &os; a.obi = &obi; a.url = kLongUrl;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_bp_start, &a, &sn);
            if (!caught || sn.code != TEST_EXC) ok_all = 0;
            ULONG r = IInternetProtocol_Release(bp);
            if (r != 0) ok_all = 0;
        }
        CHECK(ok_all, "2a Start SEH unwind loop (8x) caught & released");
        CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1 && cf.refs == cf_base,
              "2a refcount balance proto=%ld os=%ld obi=%ld cf=%ld/%ld",
              proto.refs, os.refs, obi.refs, cf.refs, cf_base);
    }

    /* 2b. H29-NSRS-03 #2: SEH unwind inside Continue() (raw + aggregated iu branches) */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2b-raw");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            g_mode = MODE_CONTINUE_THROW;
            PROTOCOLDATA pd = { 0, 1, NULL, 0 };
            UrlmonCallArgs a = { 0 };
            a.bp = bp; a.pd = &pd;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_bp_continue, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC, "2b-raw Continue SEH caught=0x%lx", (unsigned long)sn.code);
            g_mode = MODE_NORMAL;
            IInternetProtocolSink_ReportResult(g_inner_sink, S_OK, 0, NULL);
            CHECK(IInternetProtocol_Terminate(bp, 0) == S_OK, "2b-raw Terminate after Continue unwind");
            CHECK(IInternetProtocol_Release(bp) == 0, "2b-raw bp Release == 0");
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1, "2b-raw refs balanced");
        }

        bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kAggUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2b-iu");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kAggUrl, &os.iface, &obi.iface, 0, 0);
            IInternetProtocolSink_ReportResult(g_inner_sink, S_OK, 0, NULL);
            IInternetProtocol_Terminate(bp, 0);
            g_mode = MODE_AGG_CONTINUE_THROW;
            PROTOCOLDATA pd = { 0, 2, NULL, 0 };
            UrlmonCallArgs a = { 0 };
            a.bp = bp; a.pd = &pd;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_bp_continue, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC, "2b-iu Continue SEH caught=0x%lx", (unsigned long)sn.code);
            CHECK(IInternetProtocol_Release(bp) == 0, "2b-iu bp Release == 0");
            CHECK(agg_proto.refs == 1 && os.refs == 1 && obi.refs == 1,
                  "2b-iu refs balanced agg=%ld os=%ld obi=%ld", agg_proto.refs, os.refs, obi.refs);
        }
    }

    /* 2c. H29-NSRS-03 #2: SEH unwind inside try_install_mime_filter (shim + sp_fp + gmime + m live) */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2c");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            g_mode = MODE_MIME_QI_THROW;
            UrlmonCallArgs a = { 0 };
            a.sink = g_inner_sink;
            a.prog_code = 22 /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */;
            a.prog_text = kLongMime;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_sink_progress, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC, "2c MIME filter QI SEH caught=0x%lx", (unsigned long)sn.code);
            g_mode = MODE_NORMAL;
            IInternetProtocolSink_ReportResult(g_inner_sink, S_OK, 0, NULL);
            IInternetProtocol_Terminate(bp, 0);
            CHECK(IInternetProtocol_Release(bp) == 0, "2c bp Release == 0");
            CHECK(filter_proto.refs == 1 && filter_cf.refs == filter_cf_base && proto.refs == 1,
                  "2c refs balanced fp=%ld fcf=%ld/%ld proto=%ld",
                  filter_proto.refs, filter_cf.refs, filter_cf_base, proto.refs);
        }
    }

    /* 2d. H29-NSRS-03 #2 + H29-NSRS-01 sibling: call_outer_report_data deferred result flush
     *     (i) SEH unwind in flushed ReportResult, (ii) reentrant Release of bp in ReportData before flush */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2d-i");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, PI_APARTMENTTHREADED, 0);
            g_mode = MODE_DEFERRED_RESULT_THROW;
            g_outer_report_result_calls = 0;
            UrlmonCallArgs a = { 0 };
            a.sink = g_inner_sink;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_sink_data, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC && g_outer_report_result_calls == 1,
                  "2d-i deferred ReportResult SEH caught=%d code=0x%lx rr=%d",
                  caught, (unsigned long)sn.code, g_outer_report_result_calls);
            g_mode = MODE_NORMAL;
            IInternetProtocol_Terminate(bp, 0);
            CHECK(IInternetProtocol_Release(bp) == 0, "2d-i bp Release == 0");
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1, "2d-i refs balanced");
        }

        bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2d-ii");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, PI_APARTMENTTHREADED, 0);
            g_mode = MODE_DEFERRED_RESULT_RELEASE_BP;
            g_bp_to_release = bp;
            g_bp_released_in_cb = 0;
            g_outer_report_result_calls = 0;
            hr = IInternetProtocolSink_ReportData(g_inner_sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 16, 16);
            CHECK(hr == S_OK && g_bp_released_in_cb == 1 && g_outer_report_result_calls == 1,
                  "2d-ii deferred flush after reentrant Release hr=0x%lx cb=%d rr=%d",
                  (unsigned long)hr, g_bp_released_in_cb, g_outer_report_result_calls);
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1, "2d-ii refs balanced");
        }
    }

    /* 2e. H29-NSRS-03 #2: handle_sink_result SEH unwind (non-redirect long string + redirect filter Release unwind) */
    {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2e-nonredir");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            g_mode = MODE_NONREDIR_RESULT_THROW;
            UrlmonCallArgs a = { 0 };
            a.sink = g_inner_sink;
            a.res_hr = S_OK;
            a.res_str = L"h29_nonredir_long_result_string_exceeding_sso_0123456789abcdef";
            struct seh_node sn = { 0 };
            int caught = seh_call(call_sink_result, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC, "2e-nonredir ReportResult SEH caught");
            g_mode = MODE_NORMAL;
            IInternetProtocol_Terminate(bp, 0);
            CHECK(IInternetProtocol_Release(bp) == 0, "2e-nonredir bp Release == 0");
            CHECK(proto.refs == 1 && os.refs == 1 && obi.refs == 1, "2e-nonredir refs balanced");
        }

        bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, kLongUrl, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding 2e-redir");
        if (bp) {
            g_mode = MODE_NORMAL;
            g_inner_sink = NULL;
            IInternetProtocol_Start(bp, kLongUrl, &os.iface, &obi.iface, 0, 0);
            /* Install MIME filter normally, then make filter Release() throw during redirect teardown */
            IInternetProtocolSink_ReportProgress(g_inner_sink, 22, kLongMime);
            CHECK(filter_proto.refs > 1, "2e-redir filter installed refs=%ld", filter_proto.refs);
            filter_proto.throw_on_rel = 1;
            UrlmonCallArgs a = { 0 };
            a.sink = g_inner_sink;
            a.res_hr = (HRESULT)0x800C0014u; /* INET_E_REDIRECT_FAILED */
            a.res_str = kLongUrl;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_sink_result, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC, "2e-redir filter Release SEH caught");
            filter_proto.throw_on_rel = 0;
            CHECK(IInternetProtocol_Release(bp) == 0, "2e-redir bp Release == 0");
            CHECK(filter_proto.refs == 1 && proto.refs == 1 && os.refs == 1 && obi.refs == 1,
                  "2e-redir refs balanced fp=%ld proto=%ld os=%ld obi=%ld",
                  filter_proto.refs, proto.refs, os.refs, obi.refs);
        }
    }

    IInternetSession_UnregisterMimeFilter(sess, &filter_cf.iface, kLongMime);
    IInternetSession_UnregisterNameSpace(sess, &agg_cf.iface, kAggScheme);
    IInternetSession_UnregisterNameSpace(sess, &cf.iface, kLongScheme);
    IInternetSession_Release(sess);
}

/* =========================================================================
 * Part 2: hnetcfg SEH unwind tests (H29-NSRS-03 #4 + siblings)
 * ========================================================================= */

static const WCHAR kLongStr1[] = L"H29_Long_Firewall_String_One_Exceeding_SSO_Threshold_0123456789ABCDEF";
static const WCHAR kLongStr2[] = L"H29_Long_Firewall_String_Two_Exceeding_SSO_Threshold_FEDCBA9876543210";

/* --- Custom INetFwRule3 (covers INetFwRule, INetFwRule2, INetFwRule3) --- */
typedef struct {
    INetFwRule3 iface;
    LONG refs;
    int throw_stage; /* 0=none, 1=get_RemotePorts, 2=get_EdgeTraversalOptions, 3=get_RemoteUserAuthorizedList */
} TestFwRule;

static HRESULT WINAPI TFR_QI(INetFwRule3 *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) ||
        IsEqualIID(riid, &IID_INetFwRule) || IsEqualIID(riid, &IID_INetFwRule2) ||
        IsEqualIID(riid, &IID_INetFwRule3)) {
        *ppv = iface;
        INetFwRule3_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI TFR_AddRef(INetFwRule3 *iface) { return (ULONG)InterlockedIncrement(&((TestFwRule *)iface)->refs); }
static ULONG WINAPI TFR_Release(INetFwRule3 *iface) { return (ULONG)InterlockedDecrement(&((TestFwRule *)iface)->refs); }
static HRESULT WINAPI TFR_GTIC(INetFwRule3 *i, UINT *c) { (void)i; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI TFR_GTI(INetFwRule3 *i, UINT a, LCID l, ITypeInfo **t) { (void)i; (void)a; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI TFR_GION(INetFwRule3 *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI TFR_Invoke(INetFwRule3 *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)i; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }

static HRESULT WINAPI TFR_get_Name(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFR_put_Name(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Desc(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr2); return S_OK; }
static HRESULT WINAPI TFR_put_Desc(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_App(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFR_put_App(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Svc(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr2); return S_OK; }
static HRESULT WINAPI TFR_put_Svc(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Proto(INetFwRule3 *i, LONG *v) { (void)i; *v = 6; return S_OK; }
static HRESULT WINAPI TFR_put_Proto(INetFwRule3 *i, LONG v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_LPorts(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(L"80,443,8080,8443,9000-9999"); return S_OK; }
static HRESULT WINAPI TFR_put_LPorts(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_RPorts(INetFwRule3 *i, BSTR *v)
{
    TestFwRule *self = (TestFwRule *)i;
    if (self->throw_stage == 1) RaiseException(TEST_EXC, 0, 0, NULL);
    *v = SysAllocString(L"*");
    return S_OK;
}
static HRESULT WINAPI TFR_put_RPorts(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_LAddrs(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(L"*"); return S_OK; }
static HRESULT WINAPI TFR_put_LAddrs(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_RAddrs(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(L"*"); return S_OK; }
static HRESULT WINAPI TFR_put_RAddrs(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Icmp(INetFwRule3 *i, BSTR *v) { (void)i; *v = NULL; return S_OK; }
static HRESULT WINAPI TFR_put_Icmp(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Dir(INetFwRule3 *i, NET_FW_RULE_DIRECTION *v) { (void)i; *v = NET_FW_RULE_DIR_IN; return S_OK; }
static HRESULT WINAPI TFR_put_Dir(INetFwRule3 *i, NET_FW_RULE_DIRECTION v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Ifaces(INetFwRule3 *i, VARIANT *v) { (void)i; VariantInit(v); return S_OK; }
static HRESULT WINAPI TFR_put_Ifaces(INetFwRule3 *i, VARIANT v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_IfaceTypes(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(L"All"); return S_OK; }
static HRESULT WINAPI TFR_put_IfaceTypes(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Enabled(INetFwRule3 *i, VARIANT_BOOL *v) { (void)i; *v = VARIANT_TRUE; return S_OK; }
static HRESULT WINAPI TFR_put_Enabled(INetFwRule3 *i, VARIANT_BOOL v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Grouping(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr2); return S_OK; }
static HRESULT WINAPI TFR_put_Grouping(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Profiles(INetFwRule3 *i, LONG *v) { (void)i; *v = NET_FW_PROFILE2_ALL; return S_OK; }
static HRESULT WINAPI TFR_put_Profiles(INetFwRule3 *i, LONG v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Edge(INetFwRule3 *i, VARIANT_BOOL *v) { (void)i; *v = VARIANT_FALSE; return S_OK; }
static HRESULT WINAPI TFR_put_Edge(INetFwRule3 *i, VARIANT_BOOL v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Action(INetFwRule3 *i, NET_FW_ACTION *v) { (void)i; *v = NET_FW_ACTION_ALLOW; return S_OK; }
static HRESULT WINAPI TFR_put_Action(INetFwRule3 *i, NET_FW_ACTION v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_EdgeOpt(INetFwRule3 *i, LONG *v)
{
    TestFwRule *self = (TestFwRule *)i;
    if (self->throw_stage == 2) RaiseException(TEST_EXC, 0, 0, NULL);
    *v = 0;
    return S_OK;
}
static HRESULT WINAPI TFR_put_EdgeOpt(INetFwRule3 *i, LONG v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_PkgId(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFR_put_PkgId(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_Owner(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr2); return S_OK; }
static HRESULT WINAPI TFR_put_Owner(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_LUserAuth(INetFwRule3 *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFR_put_LUserAuth(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_RUserAuth(INetFwRule3 *i, BSTR *v)
{
    TestFwRule *self = (TestFwRule *)i;
    if (self->throw_stage == 3) RaiseException(TEST_EXC, 0, 0, NULL);
    *v = NULL;
    return S_OK;
}
static HRESULT WINAPI TFR_put_RUserAuth(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_RMachAuth(INetFwRule3 *i, BSTR *v) { (void)i; *v = NULL; return S_OK; }
static HRESULT WINAPI TFR_put_RMachAuth(INetFwRule3 *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFR_get_SecFlags(INetFwRule3 *i, LONG *v) { (void)i; *v = 0; return S_OK; }
static HRESULT WINAPI TFR_put_SecFlags(INetFwRule3 *i, LONG v) { (void)i; (void)v; return S_OK; }

static const INetFwRule3Vtbl kTestFwRuleVtbl = {
    TFR_QI, TFR_AddRef, TFR_Release, TFR_GTIC, TFR_GTI, TFR_GION, TFR_Invoke,
    TFR_get_Name, TFR_put_Name, TFR_get_Desc, TFR_put_Desc, TFR_get_App, TFR_put_App,
    TFR_get_Svc, TFR_put_Svc, TFR_get_Proto, TFR_put_Proto, TFR_get_LPorts, TFR_put_LPorts,
    TFR_get_RPorts, TFR_put_RPorts, TFR_get_LAddrs, TFR_put_LAddrs, TFR_get_RAddrs, TFR_put_RAddrs,
    TFR_get_Icmp, TFR_put_Icmp, TFR_get_Dir, TFR_put_Dir, TFR_get_Ifaces, TFR_put_Ifaces,
    TFR_get_IfaceTypes, TFR_put_IfaceTypes, TFR_get_Enabled, TFR_put_Enabled,
    TFR_get_Grouping, TFR_put_Grouping, TFR_get_Profiles, TFR_put_Profiles,
    TFR_get_Edge, TFR_put_Edge, TFR_get_Action, TFR_put_Action,
    TFR_get_EdgeOpt, TFR_put_EdgeOpt,
    TFR_get_PkgId, TFR_put_PkgId, TFR_get_Owner, TFR_put_Owner,
    TFR_get_LUserAuth, TFR_put_LUserAuth, TFR_get_RUserAuth, TFR_put_RUserAuth,
    TFR_get_RMachAuth, TFR_put_RMachAuth, TFR_get_SecFlags, TFR_put_SecFlags
};

/* --- Custom INetFwProduct --- */
typedef struct {
    INetFwProduct iface;
    LONG refs;
    int throw_cats;
} TestFwProduct;

static HRESULT WINAPI TFP_QI(INetFwProduct *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_INetFwProduct)) {
        *p = i; INetFwProduct_AddRef(i); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI TFP_AddRef(INetFwProduct *i) { return (ULONG)InterlockedIncrement(&((TestFwProduct *)i)->refs); }
static ULONG WINAPI TFP_Release(INetFwProduct *i) { return (ULONG)InterlockedDecrement(&((TestFwProduct *)i)->refs); }
static HRESULT WINAPI TFP_GTIC(INetFwProduct *i, UINT *c) { (void)i; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI TFP_GTI(INetFwProduct *i, UINT a, LCID l, ITypeInfo **t) { (void)i; (void)a; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI TFP_GION(INetFwProduct *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI TFP_Invoke(INetFwProduct *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)i; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI TFP_get_RuleCategories(INetFwProduct *i, VARIANT *v)
{
    TestFwProduct *self = (TestFwProduct *)i;
    if (self->throw_cats) RaiseException(TEST_EXC, 0, 0, NULL);
    VariantInit(v);
    return S_OK;
}
static HRESULT WINAPI TFP_put_RuleCategories(INetFwProduct *i, VARIANT v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFP_get_DisplayName(INetFwProduct *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFP_put_DisplayName(INetFwProduct *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFP_get_PathToSignedProductExe(INetFwProduct *i, BSTR *v) { (void)i; *v = NULL; return S_OK; }
static const INetFwProductVtbl kTestFwProductVtbl = {
    TFP_QI, TFP_AddRef, TFP_Release, TFP_GTIC, TFP_GTI, TFP_GION, TFP_Invoke,
    TFP_get_RuleCategories, TFP_put_RuleCategories, TFP_get_DisplayName, TFP_put_DisplayName,
    TFP_get_PathToSignedProductExe
};

/* --- Custom INetFwOpenPort (sibling) --- */
typedef struct {
    INetFwOpenPort iface;
    LONG refs;
    int throw_remote;
} TestFwPort;

static HRESULT WINAPI TFOP_QI(INetFwOpenPort *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_INetFwOpenPort)) {
        *p = i; INetFwOpenPort_AddRef(i); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI TFOP_AddRef(INetFwOpenPort *i) { return (ULONG)InterlockedIncrement(&((TestFwPort *)i)->refs); }
static ULONG WINAPI TFOP_Release(INetFwOpenPort *i) { return (ULONG)InterlockedDecrement(&((TestFwPort *)i)->refs); }
static HRESULT WINAPI TFOP_GTIC(INetFwOpenPort *i, UINT *c) { (void)i; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI TFOP_GTI(INetFwOpenPort *i, UINT a, LCID l, ITypeInfo **t) { (void)i; (void)a; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI TFOP_GION(INetFwOpenPort *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI TFOP_Invoke(INetFwOpenPort *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)i; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI TFOP_get_Name(INetFwOpenPort *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFOP_put_Name(INetFwOpenPort *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_IpVer(INetFwOpenPort *i, NET_FW_IP_VERSION *v) { (void)i; *v = NET_FW_IP_VERSION_ANY; return S_OK; }
static HRESULT WINAPI TFOP_put_IpVer(INetFwOpenPort *i, NET_FW_IP_VERSION v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_Proto(INetFwOpenPort *i, NET_FW_IP_PROTOCOL *v) { (void)i; *v = NET_FW_IP_PROTOCOL_TCP; return S_OK; }
static HRESULT WINAPI TFOP_put_Proto(INetFwOpenPort *i, NET_FW_IP_PROTOCOL v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_Port(INetFwOpenPort *i, LONG *v) { (void)i; *v = 29440; return S_OK; }
static HRESULT WINAPI TFOP_put_Port(INetFwOpenPort *i, LONG v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_Scope(INetFwOpenPort *i, NET_FW_SCOPE *v) { (void)i; *v = NET_FW_SCOPE_ALL; return S_OK; }
static HRESULT WINAPI TFOP_put_Scope(INetFwOpenPort *i, NET_FW_SCOPE v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_RAddrs(INetFwOpenPort *i, BSTR *v)
{
    if (((TestFwPort *)i)->throw_remote) RaiseException(TEST_EXC, 0, 0, NULL);
    *v = SysAllocString(L"*");
    return S_OK;
}
static HRESULT WINAPI TFOP_put_RAddrs(INetFwOpenPort *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_Enabled(INetFwOpenPort *i, VARIANT_BOOL *v) { (void)i; *v = VARIANT_TRUE; return S_OK; }
static HRESULT WINAPI TFOP_put_Enabled(INetFwOpenPort *i, VARIANT_BOOL v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFOP_get_BuiltIn(INetFwOpenPort *i, VARIANT_BOOL *v) { (void)i; *v = VARIANT_FALSE; return S_OK; }
static const INetFwOpenPortVtbl kTestFwPortVtbl = {
    TFOP_QI, TFOP_AddRef, TFOP_Release, TFOP_GTIC, TFOP_GTI, TFOP_GION, TFOP_Invoke,
    TFOP_get_Name, TFOP_put_Name, TFOP_get_IpVer, TFOP_put_IpVer, TFOP_get_Proto, TFOP_put_Proto,
    TFOP_get_Port, TFOP_put_Port, TFOP_get_Scope, TFOP_put_Scope, TFOP_get_RAddrs, TFOP_put_RAddrs,
    TFOP_get_Enabled, TFOP_put_Enabled, TFOP_get_BuiltIn
};

/* --- Custom INetFwAuthorizedApplication (sibling) --- */
typedef struct {
    INetFwAuthorizedApplication iface;
    LONG refs;
    int throw_remote;
} TestFwApp;

static HRESULT WINAPI TFAA_QI(INetFwAuthorizedApplication *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_INetFwAuthorizedApplication)) {
        *p = i; INetFwAuthorizedApplication_AddRef(i); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI TFAA_AddRef(INetFwAuthorizedApplication *i) { return (ULONG)InterlockedIncrement(&((TestFwApp *)i)->refs); }
static ULONG WINAPI TFAA_Release(INetFwAuthorizedApplication *i) { return (ULONG)InterlockedDecrement(&((TestFwApp *)i)->refs); }
static HRESULT WINAPI TFAA_GTIC(INetFwAuthorizedApplication *i, UINT *c) { (void)i; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI TFAA_GTI(INetFwAuthorizedApplication *i, UINT a, LCID l, ITypeInfo **t) { (void)i; (void)a; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI TFAA_GION(INetFwAuthorizedApplication *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI TFAA_Invoke(INetFwAuthorizedApplication *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)i; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI TFAA_get_Name(INetFwAuthorizedApplication *i, BSTR *v) { (void)i; *v = SysAllocString(kLongStr1); return S_OK; }
static HRESULT WINAPI TFAA_put_Name(INetFwAuthorizedApplication *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFAA_get_Img(INetFwAuthorizedApplication *i, BSTR *v) { (void)i; *v = SysAllocString(L"C:\\h29_long_directory_name_0123456789\\test_app.exe"); return S_OK; }
static HRESULT WINAPI TFAA_put_Img(INetFwAuthorizedApplication *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFAA_get_IpVer(INetFwAuthorizedApplication *i, NET_FW_IP_VERSION *v) { (void)i; *v = NET_FW_IP_VERSION_ANY; return S_OK; }
static HRESULT WINAPI TFAA_put_IpVer(INetFwAuthorizedApplication *i, NET_FW_IP_VERSION v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFAA_get_Scope(INetFwAuthorizedApplication *i, NET_FW_SCOPE *v) { (void)i; *v = NET_FW_SCOPE_ALL; return S_OK; }
static HRESULT WINAPI TFAA_put_Scope(INetFwAuthorizedApplication *i, NET_FW_SCOPE v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFAA_get_RAddrs(INetFwAuthorizedApplication *i, BSTR *v)
{
    if (((TestFwApp *)i)->throw_remote) RaiseException(TEST_EXC, 0, 0, NULL);
    *v = SysAllocString(L"*");
    return S_OK;
}
static HRESULT WINAPI TFAA_put_RAddrs(INetFwAuthorizedApplication *i, BSTR v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI TFAA_get_Enabled(INetFwAuthorizedApplication *i, VARIANT_BOOL *v) { (void)i; *v = VARIANT_TRUE; return S_OK; }
static HRESULT WINAPI TFAA_put_Enabled(INetFwAuthorizedApplication *i, VARIANT_BOOL v) { (void)i; (void)v; return S_OK; }
static const INetFwAuthorizedApplicationVtbl kTestFwAppVtbl = {
    TFAA_QI, TFAA_AddRef, TFAA_Release, TFAA_GTIC, TFAA_GTI, TFAA_GION, TFAA_Invoke,
    TFAA_get_Name, TFAA_put_Name, TFAA_get_Img, TFAA_put_Img, TFAA_get_IpVer, TFAA_put_IpVer,
    TFAA_get_Scope, TFAA_put_Scope, TFAA_get_RAddrs, TFAA_put_RAddrs, TFAA_get_Enabled, TFAA_put_Enabled
};

typedef struct {
    INetFwRules *rules;
    INetFwRule *rule;
    INetFwProducts *prods;
    INetFwProduct *prod;
    IUnknown *reg;
    INetFwOpenPorts *ports;
    INetFwOpenPort *port;
    INetFwAuthorizedApplications *apps;
    INetFwAuthorizedApplication *app;
    HRESULT hr;
} FwCallArgs;

static void call_fw_rules_add(void *arg)
{
    FwCallArgs *a = (FwCallArgs *)arg;
    a->hr = INetFwRules_Add(a->rules, a->rule);
}
static void call_fw_products_reg(void *arg)
{
    FwCallArgs *a = (FwCallArgs *)arg;
    a->hr = INetFwProducts_Register(a->prods, a->prod, &a->reg);
}
static void call_fw_ports_add(void *arg)
{
    FwCallArgs *a = (FwCallArgs *)arg;
    a->hr = INetFwOpenPorts_Add(a->ports, a->port);
}
static void call_fw_apps_add(void *arg)
{
    FwCallArgs *a = (FwCallArgs *)arg;
    a->hr = INetFwAuthorizedApplications_Add(a->apps, a->app);
}

static void test_hnetcfg_h29(void)
{
    /* 3a. INetFwRules::Add SEH unwind across stages 1, 2, 3 + normal Add/Remove */
    INetFwPolicy2 *pol = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&pol);
    CHECK(hr == S_OK && pol != NULL, "CoCreateInstance NetFwPolicy2 hr=0x%lx", (unsigned long)hr);
    if (pol) {
        INetFwRules *rules = NULL;
        hr = INetFwPolicy2_get_Rules(pol, &rules);
        CHECK(hr == S_OK && rules != NULL, "get_Rules hr=0x%lx", (unsigned long)hr);
        if (rules) {
            TestFwRule tr = { { &kTestFwRuleVtbl }, 1, 0 };
            for (int stage = 1; stage <= 3; stage++) {
                tr.throw_stage = stage;
                FwCallArgs a = { 0 };
                a.rules = rules;
                a.rule = (INetFwRule *)&tr.iface;
                struct seh_node sn = { 0 };
                int caught = seh_call(call_fw_rules_add, &a, &sn);
                CHECK(caught && sn.code == TEST_EXC, "FwRules::Add SEH stage=%d caught=%d code=0x%lx",
                      stage, caught, (unsigned long)sn.code);
                CHECK(tr.refs == 1, "FwRules::Add stage=%d refcount balance refs=%ld", stage, tr.refs);
            }
            /* Normal Add & Remove still work */
            tr.throw_stage = 0;
            hr = INetFwRules_Add(rules, (INetFwRule *)&tr.iface);
            CHECK(hr == S_OK && tr.refs == 1, "FwRules::Add normal hr=0x%lx refs=%ld", (unsigned long)hr, tr.refs);
            BSTR bname = SysAllocString(kLongStr1);
            CHECK(INetFwRules_Remove(rules, bname) == S_OK, "FwRules::Remove normal");
            SysFreeString(bname);
            INetFwRules_Release(rules);
        }
        INetFwPolicy2_Release(pol);
    }

    /* 3b. INetFwProducts::Register SEH unwind + normal Register */
    INetFwProducts *prods = NULL;
    hr = CoCreateInstance(&CLSID_NetFwProducts, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProducts, (void **)&prods);
    CHECK(hr == S_OK && prods != NULL, "CoCreateInstance NetFwProducts hr=0x%lx", (unsigned long)hr);
    if (prods) {
        TestFwProduct tp = { { &kTestFwProductVtbl }, 1, 1 };
        int ok_all = 1;
        for (int i = 0; i < 8; i++) {
            FwCallArgs a = { 0 };
            a.prods = prods;
            a.prod = &tp.iface;
            struct seh_node sn = { 0 };
            int caught = seh_call(call_fw_products_reg, &a, &sn);
            if (!caught || sn.code != TEST_EXC || a.reg != NULL) ok_all = 0;
        }
        CHECK(ok_all && tp.refs == 1, "FwProducts::Register SEH unwind (8x) ok=%d refs=%ld", ok_all, tp.refs);

        tp.throw_cats = 0;
        IUnknown *reg = NULL;
        hr = INetFwProducts_Register(prods, &tp.iface, &reg);
        CHECK(hr == S_OK && reg != NULL, "FwProducts::Register normal hr=0x%lx", (unsigned long)hr);
        if (reg) IUnknown_Release(reg);
        INetFwProducts_Release(prods);
    }

    /* 3c. Siblings: INetFwOpenPorts::Add and INetFwAuthorizedApplications::Add SEH unwind + normal */
    INetFwMgr *mgr = NULL;
    hr = CoCreateInstance(&CLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance NetFwMgr hr=0x%lx", (unsigned long)hr);
    if (mgr) {
        INetFwPolicy *lp = NULL;
        INetFwProfile *prof = NULL;
        if (INetFwMgr_get_LocalPolicy(mgr, &lp) == S_OK && lp) {
            if (INetFwPolicy_get_CurrentProfile(lp, &prof) == S_OK && prof) {
                INetFwOpenPorts *ports = NULL;
                if (INetFwProfile_get_GloballyOpenPorts(prof, &ports) == S_OK && ports) {
                    TestFwPort tp = { { &kTestFwPortVtbl }, 1, 1 };
                    FwCallArgs a = { 0 };
                    a.ports = ports; a.port = &tp.iface;
                    struct seh_node sn = { 0 };
                    int caught = seh_call(call_fw_ports_add, &a, &sn);
                    CHECK(caught && sn.code == TEST_EXC && tp.refs == 1,
                          "FwOpenPorts::Add SEH caught=%d code=0x%lx refs=%ld", caught, (unsigned long)sn.code, tp.refs);
                    tp.throw_remote = 0;
                    CHECK(INetFwOpenPorts_Add(ports, &tp.iface) == S_OK, "FwOpenPorts::Add normal");
                    CHECK(INetFwOpenPorts_Remove(ports, 29440, NET_FW_IP_PROTOCOL_TCP) == S_OK, "FwOpenPorts::Remove");
                    INetFwOpenPorts_Release(ports);
                }

                INetFwAuthorizedApplications *apps = NULL;
                if (INetFwProfile_get_AuthorizedApplications(prof, &apps) == S_OK && apps) {
                    TestFwApp ta = { { &kTestFwAppVtbl }, 1, 1 };
                    FwCallArgs a = { 0 };
                    a.apps = apps; a.app = &ta.iface;
                    struct seh_node sn = { 0 };
                    int caught = seh_call(call_fw_apps_add, &a, &sn);
                    CHECK(caught && sn.code == TEST_EXC && ta.refs == 1,
                          "FwAuthorizedApplications::Add SEH caught=%d code=0x%lx refs=%ld", caught, (unsigned long)sn.code, ta.refs);
                    ta.throw_remote = 0;
                    CHECK(INetFwAuthorizedApplications_Add(apps, &ta.iface) == S_OK, "FwAuthorizedApplications::Add normal");
                    BSTR bimg = SysAllocString(L"C:\\h29_long_directory_name_0123456789\\test_app.exe");
                    CHECK(INetFwAuthorizedApplications_Remove(apps, bimg) == S_OK, "FwAuthorizedApplications::Remove");
                    SysFreeString(bimg);
                    INetFwAuthorizedApplications_Release(apps);
                }
                INetFwProfile_Release(prof);
            }
            INetFwPolicy_Release(lp);
        }
        INetFwMgr_Release(mgr);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_urlmon_h29();
    test_hnetcfg_h29();

    CoUninitialize();
    printf("test_h29_urlmon_hnet_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H29_URLMON_HNET_1440 OK\n");
    return g_fail ? 1 : 0;
}
