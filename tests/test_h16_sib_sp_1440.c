/*
 * Regression test for Hunt-16 Systemic Siblings:
 *   - SIB-H16SP-2  (src/qmgr.cpp): throwing shared_ptr + GetNotifyInterface stack shared_ptr SEH leak
 *   - SIB-H16SP-3  (src/snmp_net_ext.cpp): WSD UDP/HTTP/Publisher throwing shared_ptr + stack shared_ptr SEH leaks
 *   - SIB-H16SP-7  (src/activeds.cpp): put/get DiscretionaryAcl & SystemAcl throwing shared_ptr + SEH leaks
 *   - SIB-H16SP-10 (src/atl.cpp): AtlAxGetControl, WM_ATLGETCONTROL, AttachControl, WM_NCDESTROY SEH leaks
 *   - SIB-H16SP-13 (src/mshtml_activex.cpp): attach_event_sink throwing shared_ptr + close() SEH leak
 *   - SIB-H16SP-17 (src/wbemdisp.cpp): SWbemPrivilegeSet::Add throwing shared_ptr under lock_
 *   - SIB-H16SP-21 (src/mshtml_script.cpp): exec_script stack shared_ptr SEH leak
 *   - SIB-H16SA-1  (src/builtin_programs.cpp): hostname.exe raw gethostname fallback -> tt_fp::dns_host_name
 *   - SIB-H16SA-6  (src/dhcpcsvc.cpp): DhcpRequestParams OPT_HOST_NAME raw gethostname -> tt_fp::dns_host_name
 *   - SIB-H16SA-16 (src/session.cpp): WTSOpenServer raw gethostname -> tt_fp::dns_host_name
 *   - SIB-H16W-49  (src/user32_shell_legacy_ext.cpp): WNDPROC_CALLBACK NX probe -> tt_code_callable
 *   - SIB-H16W-39  (src/combase_proxy_ext.cpp): NdrpFindInterface pIIDLookupRtn NX probe -> tt_code_callable
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <mshtml.h>
#include <dispex.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define H16_SEH_CODE 0xE0001440u

/* ==== Dual-arch SEH helper (same pattern as tests/callback_exceptions_1440.c) ==== */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h16_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h16_seh_land[];
__asm__(
    ".text\n.globl h16_seh_call\n.def h16_seh_call; .scl 2; .type 32; .endef\n.seh_proc h16_seh_call\nh16_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h16_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h16_seh_land\nh16_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h16_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h16_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h16_seh_frame {
    struct h16_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h16_seh_handler(
    EXCEPTION_RECORD *r, struct h16_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h16_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h16_seh_frame f;
    f.prev = (struct h16_seh_frame *)__readfsdword(0);
    f.handler = h16_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ==== Generic throwing COM mock (IUnknown + IDispatch + IOleObject SetClientSite) ==== */
typedef struct MockThrowCom MockThrowCom;
typedef struct MockThrowComVtbl {
    HRESULT (WINAPI *QueryInterface)(MockThrowCom *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockThrowCom *);
    ULONG   (WINAPI *Release)(MockThrowCom *);
    /* Slots 3..6: also valid as IDispatch (GetTypeInfoCount..Invoke) or IOleObject::SetClientSite (slot 3) */
    HRESULT (WINAPI *Slot3)(MockThrowCom *, void *);
    HRESULT (WINAPI *Slot4)(MockThrowCom *, UINT, LCID, void **);
    HRESULT (WINAPI *Slot5)(MockThrowCom *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Slot6)(MockThrowCom *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} MockThrowComVtbl;

struct MockThrowCom {
    const MockThrowComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_addref;
    volatile LONG throw_qi;
    volatile LONG throw_release;
    volatile LONG set_client_site_calls;
};

static HRESULT WINAPI mt_qi(MockThrowCom *self, REFIID riid, void **ppv)
{
    if (self->throw_qi)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IOleObject)) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mt_addref(MockThrowCom *self)
{
    if (self->throw_addref)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI mt_release(MockThrowCom *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_release)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mt_slot3(MockThrowCom *self, void *p)
{
    (void)p;
    InterlockedIncrement(&self->set_client_site_calls);
    return S_OK;
}
static HRESULT WINAPI mt_slot4(MockThrowCom *s, UINT a, LCID b, void **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mt_slot5(MockThrowCom *s, REFIID a, LPOLESTR *b, UINT c, LCID d, DISPID *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mt_slot6(MockThrowCom *s, DISPID a, REFIID b, LCID c, WORD d, DISPPARAMS *e, VARIANT *f, EXCEPINFO *g, UINT *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }

static const MockThrowComVtbl g_mt_vtbl = {
    mt_qi, mt_addref, mt_release, mt_slot3, mt_slot4, mt_slot5, mt_slot6
};

static void mt_init(MockThrowCom *m)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_mt_vtbl;
    m->refs = 1;
}

/* ==================================================================
 * 1. SIB-H16SP-2: qmgr.cpp GetNotifyInterface SEH leak + BITS alloc paths
 * ================================================================== */
static const GUID kCLSID_BCM = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID kIID_IBCM  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };
static const GUID kIID_IBCJ2 = { 0x54B50739, 0x686F, 0x45EB, { 0x9D, 0xFF, 0xD6, 0xA9, 0xA0, 0xFA, 0xA9, 0xAF } };

typedef struct { LPCWSTR RemoteName; LPCWSTR LocalName; } H16_BG_FILE_INFO;
typedef struct { DWORD Target; DWORD Scheme; LPCWSTR UserName; LPCWSTR Password; } H16_BG_AUTH_CRED;

typedef struct H16_IBCM H16_IBCM;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IBCM *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IBCM *);
    ULONG   (WINAPI *Release)(H16_IBCM *);
    HRESULT (WINAPI *CreateJob)(H16_IBCM *, LPCWSTR, DWORD, GUID *, void **);
} H16_IBCMVtbl;
struct H16_IBCM { const H16_IBCMVtbl *lpVtbl; };

typedef struct H16_IBCJ H16_IBCJ;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IBCJ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IBCJ *);
    ULONG   (WINAPI *Release)(H16_IBCJ *);
    HRESULT (WINAPI *AddFileSet)(H16_IBCJ *, ULONG, H16_BG_FILE_INFO *);
    HRESULT (WINAPI *AddFile)(H16_IBCJ *, LPCWSTR, LPCWSTR);
    void *EnumFiles, *Suspend, *Resume;
    HRESULT (WINAPI *Cancel)(H16_IBCJ *);
    void *Complete, *GetId, *GetType, *GetProgress, *GetTimes, *GetState, *GetError;
    void *GetOwner, *SetDisplayName, *GetDisplayName, *SetDescription, *GetDescription;
    void *SetPriority, *GetPriority, *SetNotifyFlags, *GetNotifyFlags;
    HRESULT (WINAPI *SetNotifyInterface)(H16_IBCJ *, IUnknown *);
    HRESULT (WINAPI *GetNotifyInterface)(H16_IBCJ *, IUnknown **);
    void *SetMinRetry, *GetMinRetry, *SetNoProg, *GetNoProg, *GetErrCnt, *SetProxy, *GetProxy, *TakeOwn;
    /* IBackgroundCopyJob2 slots 35..41 */
    void *SetNotifyCmd, *GetNotifyCmd, *GetReplyProg, *GetReplyData, *SetReplyFile, *GetReplyFile;
    HRESULT (WINAPI *SetCredentials)(H16_IBCJ *, H16_BG_AUTH_CRED *);
} H16_IBCJ2Vtbl;
struct H16_IBCJ { const H16_IBCJ2Vtbl *lpVtbl; };

struct qmgr_call_ctx { H16_IBCJ *job; IUnknown *out; };
static void call_qmgr_get_notify(void *p)
{
    struct qmgr_call_ctx *c = (struct qmgr_call_ctx *)p;
    c->job->lpVtbl->GetNotifyInterface(c->job, &c->out);
}

static void test_qmgr_seh_and_alloc(void)
{
    H16_IBCM *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &kIID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance BackgroundCopyManager hr=%#lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid = { 0 };
    H16_IBCJ *job = NULL;
    hr = mgr->lpVtbl->CreateJob(mgr, L"h16-sib-sp-job", 0, &jid, (void **)&job);
    CHECK(hr == S_OK && job != NULL, "BITS CreateJob hr=%#lx", (unsigned long)hr);
    if (job) {
        H16_BG_FILE_INFO fi = { L"http://127.0.0.1/a.bin", L"C:\\h16_bits_a.bin" };
        CHECK(job->lpVtbl->AddFile(job, L"http://127.0.0.1/b.bin", L"C:\\h16_bits_b.bin") == S_OK, "BITS AddFile");
        CHECK(job->lpVtbl->AddFileSet(job, 1, &fi) == S_OK, "BITS AddFileSet");

        H16_IBCJ *job2 = NULL;
        if (job->lpVtbl->QueryInterface(job, &kIID_IBCJ2, (void **)&job2) == S_OK && job2) {
            H16_BG_AUTH_CRED cred = { 1, 1, L"user", L"pass" };
            CHECK(job2->lpVtbl->SetCredentials(job2, &cred) == S_OK, "BITS SetCredentials");
            job2->lpVtbl->Release(job2);
        }

        MockThrowCom cb;
        mt_init(&cb);
        hr = job->lpVtbl->SetNotifyInterface(job, (IUnknown *)&cb);
        CHECK(hr == S_OK && cb.refs == 2, "BITS SetNotifyInterface hr=%#lx refs=%ld", (unsigned long)hr, (long)cb.refs);

        cb.throw_addref = 1;
        struct qmgr_call_ctx ctx = { job, NULL };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_qmgr_get_notify, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_SEH_CODE, "BITS GetNotifyInterface SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        cb.throw_addref = 0;

        CHECK(job->lpVtbl->SetNotifyInterface(job, NULL) == S_OK, "BITS SetNotifyInterface(NULL)");
        CHECK(cb.refs == 1, "SIB-H16SP-2 qmgr GetNotifyInterface leaked NotifyRef on SEH (refs=%ld, want 1)", (long)cb.refs);

        job->lpVtbl->Cancel(job);
        job->lpVtbl->Release(job);
    }
    mgr->lpVtbl->Release(mgr);
}

/* ==================================================================
 * 2. SIB-H16SP-3: snmp_net_ext.cpp WSD UDP/HTTP/Publisher SEH leaks
 * ================================================================== */
typedef struct H16_WsdUdp H16_WsdUdp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_WsdUdp *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(H16_WsdUdp *);
    ULONG   (WINAPI *Release)(H16_WsdUdp *);
    HRESULT (WINAPI *GetLocalAddress)(H16_WsdUdp *, void **);
    HRESULT (WINAPI *SetLocalAddress)(H16_WsdUdp *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(H16_WsdUdp *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(H16_WsdUdp *, void *);
} H16_WsdUdpVtbl;
struct H16_WsdUdp { const H16_WsdUdpVtbl *lpVtbl; };

typedef struct H16_WsdHttp H16_WsdHttp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_WsdHttp *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(H16_WsdHttp *);
    ULONG   (WINAPI *Release)(H16_WsdHttp *);
    HRESULT (WINAPI *GetLocalAddress)(H16_WsdHttp *, void **);
    HRESULT (WINAPI *SetLocalAddress)(H16_WsdHttp *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(H16_WsdHttp *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(H16_WsdHttp *, void *);
    void *GetLower, *SetIn, *GetIn, *SetOut, *GetOut, *SetID, *GetID;
    HRESULT (WINAPI *SetContext)(H16_WsdHttp *, void *);
    HRESULT (WINAPI *GetContext)(H16_WsdHttp *, void **);
    HRESULT (WINAPI *Clear)(H16_WsdHttp *);
} H16_WsdHttpVtbl;
struct H16_WsdHttp { const H16_WsdHttpVtbl *lpVtbl; };

typedef struct H16_WsdPub H16_WsdPub;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_WsdPub *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(H16_WsdPub *);
    ULONG   (WINAPI *Release)(H16_WsdPub *);
    HRESULT (WINAPI *SetAddressFamily)(H16_WsdPub *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(H16_WsdPub *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(H16_WsdPub *, void *);
} H16_WsdPubVtbl;
struct H16_WsdPub { const H16_WsdPubVtbl *lpVtbl; };

struct wsd_call_ctx { void *obj; int which; };
static void call_wsd_get(void *p)
{
    struct wsd_call_ctx *c = (struct wsd_call_ctx *)p;
    void *out = NULL;
    if (c->which == 0) ((H16_WsdUdp *)c->obj)->lpVtbl->GetLocalAddress((H16_WsdUdp *)c->obj, &out);
    else if (c->which == 1) ((H16_WsdUdp *)c->obj)->lpVtbl->GetRemoteAddress((H16_WsdUdp *)c->obj, &out);
    else if (c->which == 2) ((H16_WsdHttp *)c->obj)->lpVtbl->GetLocalAddress((H16_WsdHttp *)c->obj, &out);
    else if (c->which == 3) ((H16_WsdHttp *)c->obj)->lpVtbl->GetRemoteAddress((H16_WsdHttp *)c->obj, &out);
    else if (c->which == 4) ((H16_WsdHttp *)c->obj)->lpVtbl->GetContext((H16_WsdHttp *)c->obj, &out);
}

static void call_release_unk(void *p)
{
    IUnknown *u = (IUnknown *)p;
    IUnknown_Release(u);
}

static void test_wsd_seh_leaks(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary wsdapi.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_udp_t)(void **);
    typedef HRESULT (WINAPI *fn_http_t)(void **);
    typedef HRESULT (WINAPI *fn_pub_t)(void *, void **);
    fn_udp_t pUdp = (fn_udp_t)(void *)GetProcAddress(m, "WSDCreateUdpMessageParameters");
    fn_http_t pHttp = (fn_http_t)(void *)GetProcAddress(m, "WSDCreateHttpMessageParameters");
    fn_pub_t pPub = (fn_pub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pUdp && pHttp && pPub, "WSDCreate* exports");
    if (!pUdp || !pHttp || !pPub) return;

    H16_WsdUdp *udp = NULL;
    CHECK(pUdp((void **)&udp) == S_OK && udp != NULL, "WSDCreateUdpMessageParameters");
    if (udp) {
        MockThrowCom addr;
        mt_init(&addr);
        CHECK(udp->lpVtbl->SetLocalAddress(udp, &addr) == S_OK, "WSD UDP SetLocalAddress");
        CHECK(udp->lpVtbl->SetRemoteAddress(udp, &addr) == S_OK, "WSD UDP SetRemoteAddress");
        CHECK(addr.refs == 3, "WSD UDP refs=%ld want 3", (long)addr.refs);

        addr.throw_addref = 1;
        for (int w = 0; w <= 1; w++) {
            struct wsd_call_ctx ctx = { udp, w };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_wsd_get, &ctx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WSD UDP get(%d) SEH caught=%d", w, caught);
        }
        addr.throw_addref = 0;

        CHECK(udp->lpVtbl->SetLocalAddress(udp, NULL) == S_OK, "WSD UDP ClearLocal");
        CHECK(udp->lpVtbl->SetRemoteAddress(udp, NULL) == S_OK, "WSD UDP ClearRemote");
        CHECK(addr.refs == 1, "SIB-H16SP-3 WSD UDP GetLocal/RemoteAddress leaked ref on SEH (refs=%ld, want 1)", (long)addr.refs);

        /* R1: ~WsdUdpMsgParamsImpl multi-ref destructor SEH must still release remote_ */
        MockThrowCom ul, ur;
        mt_init(&ul); mt_init(&ur);
        CHECK(udp->lpVtbl->SetLocalAddress(udp, &ul) == S_OK, "WSD UDP dtor SetLocal");
        CHECK(udp->lpVtbl->SetRemoteAddress(udp, &ur) == S_OK, "WSD UDP dtor SetRemote");
        ul.throw_release = 1;
        {
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_release_unk, udp, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WSD UDP dtor SEH caught=%d", caught);
        }
        ul.throw_release = 0;
        CHECK(ul.refs == 1 && ur.refs == 1, "R1 WSD UDP dtor leaked remote on SEH (l=%ld r=%ld)", (long)ul.refs, (long)ur.refs);
    }

    H16_WsdHttp *http = NULL;
    CHECK(pHttp((void **)&http) == S_OK && http != NULL, "WSDCreateHttpMessageParameters");
    if (http) {
        MockThrowCom unk;
        mt_init(&unk);
        CHECK(http->lpVtbl->SetLocalAddress(http, &unk) == S_OK, "WSD HTTP SetLocalAddress");
        CHECK(http->lpVtbl->SetRemoteAddress(http, &unk) == S_OK, "WSD HTTP SetRemoteAddress");
        CHECK(http->lpVtbl->SetContext(http, &unk) == S_OK, "WSD HTTP SetContext");
        CHECK(unk.refs == 4, "WSD HTTP refs=%ld want 4", (long)unk.refs);

        unk.throw_addref = 1;
        for (int w = 2; w <= 4; w++) {
            struct wsd_call_ctx ctx = { http, w };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_wsd_get, &ctx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WSD HTTP get(%d) SEH caught=%d", w, caught);
        }
        unk.throw_addref = 0;

        CHECK(http->lpVtbl->Clear(http) == S_OK, "WSD HTTP Clear");
        CHECK(unk.refs == 1, "SIB-H16SP-3 WSD HTTP GetLocal/Remote/Context leaked ref on SEH (refs=%ld, want 1)", (long)unk.refs);

        /* R1: ~WsdHttpMsgParamsImpl multi-ref destructor SEH must still release remote_ and ctx_ */
        MockThrowCom hl, hr_m, hc;
        mt_init(&hl); mt_init(&hr_m); mt_init(&hc);
        CHECK(http->lpVtbl->SetLocalAddress(http, &hl) == S_OK, "WSD HTTP dtor SetLocal");
        CHECK(http->lpVtbl->SetRemoteAddress(http, &hr_m) == S_OK, "WSD HTTP dtor SetRemote");
        CHECK(http->lpVtbl->SetContext(http, &hc) == S_OK, "WSD HTTP dtor SetContext");
        hl.throw_release = 1;
        {
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_release_unk, http, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WSD HTTP dtor SEH caught=%d", caught);
        }
        hl.throw_release = 0;
        CHECK(hl.refs == 1 && hr_m.refs == 1 && hc.refs == 1,
              "R1 WSD HTTP dtor leaked remote/ctx on SEH (l=%ld r=%ld c=%ld)", (long)hl.refs, (long)hr_m.refs, (long)hc.refs);
    }

    H16_WsdPub *pub = NULL;
    CHECK(pPub(NULL, (void **)&pub) == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher");
    if (pub) {
        MockThrowCom sink;
        mt_init(&sink);
        CHECK(pub->lpVtbl->RegisterNotificationSink(pub, &sink) == S_OK, "WSD RegisterNotificationSink");
        CHECK(sink.refs == 2, "WSD sink refs=%ld want 2", (long)sink.refs);
        CHECK(pub->lpVtbl->UnRegisterNotificationSink(pub, &sink) == S_OK, "WSD UnRegisterNotificationSink");
        CHECK(sink.refs == 1, "WSD sink after unregister refs=%ld want 1", (long)sink.refs);
        pub->lpVtbl->Release(pub);
    }
}

/* ==================================================================
 * 3. SIB-H16SP-7: activeds.cpp get_DiscretionaryAcl / get_SystemAcl SEH leaks
 * ================================================================== */
static const GUID kIID_IADsSD = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };

typedef struct H16_IADsSD H16_IADsSD;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IADsSD *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IADsSD *);
    ULONG   (WINAPI *Release)(H16_IADsSD *);
    void *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    void *get_Rev, *put_Rev, *get_Ctrl, *put_Ctrl;
    void *get_Owner, *put_Owner, *get_OD, *put_OD;
    void *get_Group, *put_Group, *get_GD, *put_GD;
    HRESULT (WINAPI *get_DiscretionaryAcl)(H16_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_DiscretionaryAcl)(H16_IADsSD *, IDispatch *);
    void *get_DD, *put_DD;
    HRESULT (WINAPI *get_SystemAcl)(H16_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_SystemAcl)(H16_IADsSD *, IDispatch *);
} H16_IADsSDVtbl;
struct H16_IADsSD { const H16_IADsSDVtbl *lpVtbl; };

struct ads_call_ctx { H16_IADsSD *sd; int is_sacl; };
static void call_ads_get_acl(void *p)
{
    struct ads_call_ctx *c = (struct ads_call_ctx *)p;
    IDispatch *out = NULL;
    if (!c->is_sacl) c->sd->lpVtbl->get_DiscretionaryAcl(c->sd, &out);
    else c->sd->lpVtbl->get_SystemAcl(c->sd, &out);
}

static void test_activeds_seh_leaks(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    CHECK(m != NULL, "LoadLibrary activeds.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *conv_t)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(m, "ConvertSecDescriptorToVariant");
    CHECK(pConv != NULL, "ConvertSecDescriptorToVariant export");
    if (!pConv) return;

    SECURITY_DESCRIPTOR abs_sd;
    BYTE sr_sd[128] = { 0 };
    DWORD sr_len = sizeof(sr_sd);
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_len), "MakeSelfRelativeSD");

    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pConv(NULL, NULL, 0, sr_sd, sr_len, &v);
    CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant hr=%#lx vt=%d", (unsigned long)hr, (int)v.vt);
    if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
        H16_IADsSD *sd = NULL;
        hr = IDispatch_QueryInterface(v.pdispVal, &kIID_IADsSD, (void **)&sd);
        CHECK(hr == S_OK && sd != NULL, "QI IADsSecurityDescriptor hr=%#lx", (unsigned long)hr);
        if (sd) {
            MockThrowCom acl;
            mt_init(&acl);
            CHECK(sd->lpVtbl->put_DiscretionaryAcl(sd, (IDispatch *)&acl) == S_OK, "put_DiscretionaryAcl");
            CHECK(sd->lpVtbl->put_SystemAcl(sd, (IDispatch *)&acl) == S_OK, "put_SystemAcl");
            CHECK(acl.refs == 3, "ADsSD acl refs=%ld want 3", (long)acl.refs);

            acl.throw_addref = 1;
            for (int s = 0; s <= 1; s++) {
                struct ads_call_ctx ctx = { sd, s };
                struct seh_node sn = { 0 };
                int caught = h16_seh_call(call_ads_get_acl, &ctx, &sn);
                CHECK(caught == 1 && sn.code == H16_SEH_CODE, "ADsSD get_%s SEH caught=%d", s ? "Sacl" : "Dacl", caught);
            }
            acl.throw_addref = 0;

            CHECK(sd->lpVtbl->put_DiscretionaryAcl(sd, NULL) == S_OK, "put_DiscretionaryAcl(NULL)");
            CHECK(sd->lpVtbl->put_SystemAcl(sd, NULL) == S_OK, "put_SystemAcl(NULL)");
            CHECK(acl.refs == 1, "SIB-H16SP-7 activeds get_*Acl leaked AclRef on SEH (refs=%ld, want 1)", (long)acl.refs);

            /* R1: ~ADsSecurityDescriptorObj multi-ref destructor SEH must still release sacl_ */
            MockThrowCom d_acl, s_acl;
            mt_init(&d_acl); mt_init(&s_acl);
            CHECK(sd->lpVtbl->put_DiscretionaryAcl(sd, (IDispatch *)&d_acl) == S_OK, "ADsSD dtor put_Dacl");
            CHECK(sd->lpVtbl->put_SystemAcl(sd, (IDispatch *)&s_acl) == S_OK, "ADsSD dtor put_Sacl");
            sd->lpVtbl->Release(sd);
            IDispatch *sd_disp = v.pdispVal;
            v.vt = VT_EMPTY; v.pdispVal = NULL;
            d_acl.throw_release = 1;
            {
                struct seh_node sn = { 0 };
                int caught = h16_seh_call(call_release_unk, sd_disp, &sn);
                CHECK(caught == 1 && sn.code == H16_SEH_CODE, "ADsSD dtor SEH caught=%d", caught);
            }
            d_acl.throw_release = 0;
            CHECK(d_acl.refs == 1 && s_acl.refs == 1,
                  "R1 activeds ~ADsSecurityDescriptorObj leaked sacl on SEH (d=%ld s=%ld)", (long)d_acl.refs, (long)s_acl.refs);
        }
        VariantClear(&v);
    }
}

/* ==================================================================
 * 4. SIB-H16SP-10: atl.cpp AtlAxGetControl, WM_ATLGETCONTROL, AttachControl, WM_NCDESTROY SEH leaks
 * ================================================================== */
typedef BOOL    (WINAPI *pAtlAxWinInit_t)(void);
typedef HRESULT (WINAPI *pAtlAxAttachControl_t)(IUnknown *, HWND, IUnknown **);
typedef HRESULT (WINAPI *pAtlAxGetControl_t)(HWND, IUnknown **);

struct atl_call_ctx {
    pAtlAxGetControl_t get_fn;
    pAtlAxAttachControl_t attach_fn;
    HWND hwnd;
    UINT msg;
    IUnknown *ctrl;
    int kind; /* 0=GetControl, 1=SendMsg, 2=AttachControl, 3=CallWndProc */
};
static void call_atl_op(void *p)
{
    struct atl_call_ctx *c = (struct atl_call_ctx *)p;
    IUnknown *out = NULL;
    if (c->kind == 0) c->get_fn(c->hwnd, &out);
    else if (c->kind == 1) SendMessageW(c->hwnd, c->msg, 0, 0);
    else if (c->kind == 2) c->attach_fn(c->ctrl, c->hwnd, NULL);
    else if (c->kind == 3) {
        WNDPROC wp = (WNDPROC)(ULONG_PTR)GetWindowLongPtrW(c->hwnd, GWLP_WNDPROC);
        CallWindowProcW(wp, c->hwnd, c->msg, 0, 0);
    }
}

static void test_atl_seh_leaks(void)
{
    HMODULE m = LoadLibraryA("atl.dll");
    CHECK(m != NULL, "LoadLibrary atl.dll");
    if (!m) return;

    pAtlAxWinInit_t pInit = (pAtlAxWinInit_t)(void *)GetProcAddress(m, "AtlAxWinInit");
    pAtlAxAttachControl_t pAttach = (pAtlAxAttachControl_t)(void *)GetProcAddress(m, "AtlAxAttachControl");
    pAtlAxGetControl_t pGet = (pAtlAxGetControl_t)(void *)GetProcAddress(m, "AtlAxGetControl");
    CHECK(pInit && pAttach && pGet, "AtlAx* exports");
    if (!pInit || !pAttach || !pGet) return;

    CHECK(pInit() != FALSE, "AtlAxWinInit");
    HWND hw = CreateWindowExW(0, L"AtlAxWin", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW AtlAxWin");
    if (!hw) return;

    UINT wm_get_ctrl = RegisterWindowMessageW(L"WM_ATLGETCONTROL");
    MockThrowCom c1, c2;
    mt_init(&c1);
    mt_init(&c2);

    CHECK(pAttach((IUnknown *)&c1, hw, NULL) == S_OK, "AtlAxAttachControl c1");
    CHECK(c1.refs > 1, "c1 attached refs=%ld", (long)c1.refs);

    /* 4a. AtlAxGetControl + WM_ATLGETCONTROL SEH leaks */
    c1.throw_addref = 1;
    {
        struct atl_call_ctx ctx = { pGet, pAttach, hw, wm_get_ctrl, NULL, 0 };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_atl_op, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_SEH_CODE, "AtlAxGetControl SEH caught=%d", caught);
    }
    {
        struct atl_call_ctx ctx = { pGet, pAttach, hw, wm_get_ctrl, NULL, 3 };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_atl_op, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WM_ATLGETCONTROL SEH caught=%d", caught);
    }
    c1.throw_addref = 0;

    /* 4b. AttachControl replace SEH leak (old_ctrl->QI throws SEH) */
    c1.throw_qi = 1;
    {
        struct atl_call_ctx ctx = { pGet, pAttach, hw, 0, (IUnknown *)&c2, 2 };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_atl_op, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_SEH_CODE, "AttachControl replace SEH caught=%d", caught);
    }
    c1.throw_qi = 0;
    CHECK(c1.refs == 1, "SIB-H16SP-10 atl leaked c1 on GetControl/WM_ATLGETCONTROL/AttachControl SEH (refs=%ld, want 1)", (long)c1.refs);

    /* 4c. WM_NCDESTROY SEH leak (ctrl->QI throws SEH) */
    c2.throw_qi = 1;
    {
        struct atl_call_ctx ctx = { pGet, pAttach, hw, WM_NCDESTROY, NULL, 3 };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_atl_op, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_SEH_CODE, "WM_NCDESTROY SEH caught=%d", caught);
    }
    c2.throw_qi = 0;
    CHECK(c2.refs == 1, "SIB-H16SP-10 atl WM_NCDESTROY leaked c2 on SEH (refs=%ld, want 1)", (long)c2.refs);

    DestroyWindow(hw);
}

/* ==================================================================
 * 5. SIB-H16SP-13: mshtml_activex.cpp ActiveXHostImpl::close SEH leak
 * ================================================================== */
static const CLSID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const CLSID kCLSID_H16AxCtrl    = { 0xA1601440, 0x7B3D, 0x4E8A, { 0x92, 0x15, 0x3C, 0x6F, 0x4A, 0x81, 0xD2, 0xAA } };
#define H16_AX_CLSID_STR "A1601440-7B3D-4E8A-9215-3C6F4A81D2AA"

static volatile LONG g_h16_ax_refs = 0;
static volatile LONG g_h16_ax_throw_close = 0;

typedef struct {
    IOleObject ole;
    IOleClientSite *site;
} H16AxObj;

static HRESULT WINAPI h16ax_qi(IOleObject *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    *v = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleObject)) {
        InterlockedIncrement(&g_h16_ax_refs);
        *v = p;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI h16ax_ar(IOleObject *p) { (void)p; return (ULONG)InterlockedIncrement(&g_h16_ax_refs); }
static ULONG WINAPI h16ax_rl(IOleObject *p)
{
    H16AxObj *self = (H16AxObj *)p;
    LONG r = InterlockedDecrement(&g_h16_ax_refs);
    if (r == 0) {
        if (self->site) { IOleClientSite_Release(self->site); self->site = NULL; }
        free(self);
    }
    return (ULONG)r;
}
static HRESULT WINAPI h16ax_setcs(IOleObject *p, IOleClientSite *cs)
{
    H16AxObj *self = (H16AxObj *)p;
    if (self->site) { IOleClientSite_Release(self->site); self->site = NULL; }
    if (cs) { IOleClientSite_AddRef(cs); self->site = cs; }
    return S_OK;
}
static HRESULT WINAPI h16ax_getcs(IOleObject *p, IOleClientSite **cs) { (void)p; if (cs) *cs = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_sethn(IOleObject *p, LPCOLESTR a, LPCOLESTR b) { (void)p;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI h16ax_close(IOleObject *p, DWORD opt)
{
    (void)p; (void)opt;
    if (g_h16_ax_throw_close)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h16ax_setmk(IOleObject *p, DWORD w, IMoniker *m) { (void)p;(void)w;(void)m; return S_OK; }
static HRESULT WINAPI h16ax_getmk(IOleObject *p, DWORD a, DWORD w, IMoniker **m) { (void)p;(void)a;(void)w; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_initfd(IOleObject *p, IDataObject *d, BOOL f, DWORD r) { (void)p;(void)d;(void)f;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_getcd(IOleObject *p, DWORD r, IDataObject **d) { (void)p;(void)r; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_doverb(IOleObject *p, LONG v, LPMSG m, IOleClientSite *cs, LONG li, HWND hw, LPCRECT rc) { (void)p;(void)v;(void)m;(void)cs;(void)li;(void)hw;(void)rc; return S_OK; }
static HRESULT WINAPI h16ax_enumv(IOleObject *p, IEnumOLEVERB **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_upd(IOleObject *p) { (void)p; return S_OK; }
static HRESULT WINAPI h16ax_isup(IOleObject *p) { (void)p; return S_OK; }
static HRESULT WINAPI h16ax_getcls(IOleObject *p, CLSID *c) { (void)p; if (c) *c = kCLSID_H16AxCtrl; return S_OK; }
static HRESULT WINAPI h16ax_getut(IOleObject *p, DWORD f, LPOLESTR *u) { (void)p;(void)f; if (u) *u = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_setext(IOleObject *p, DWORD a, SIZEL *s) { (void)p;(void)a;(void)s; return S_OK; }
static HRESULT WINAPI h16ax_getext(IOleObject *p, DWORD a, SIZEL *s) { (void)p;(void)a;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_adv(IOleObject *p, IAdviseSink *s, DWORD *c) { (void)p;(void)s; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_unadv(IOleObject *p, DWORD c) { (void)p;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_enumadv(IOleObject *p, IEnumSTATDATA **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16ax_getms(IOleObject *p, DWORD a, DWORD *s) { (void)p;(void)a; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI h16ax_setcsch(IOleObject *p, LOGPALETTE *l) { (void)p;(void)l; return E_NOTIMPL; }

static IOleObjectVtbl g_h16ax_vtbl = {
    h16ax_qi, h16ax_ar, h16ax_rl, h16ax_setcs, h16ax_getcs, h16ax_sethn, h16ax_close,
    h16ax_setmk, h16ax_getmk, h16ax_initfd, h16ax_getcd, h16ax_doverb, h16ax_enumv,
    h16ax_upd, h16ax_isup, h16ax_getcls, h16ax_getut, h16ax_setext, h16ax_getext,
    h16ax_adv, h16ax_unadv, h16ax_enumadv, h16ax_getms, h16ax_setcsch
};

static HRESULT WINAPI h16cf_qi(IClassFactory *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    *v = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *v = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI h16cf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI h16cf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI h16cf_lock(IClassFactory *p, BOOL f) { (void)p;(void)f; return S_OK; }
static HRESULT WINAPI h16ax_cf_create(IClassFactory *p, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    H16AxObj *o = (H16AxObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->ole.lpVtbl = &g_h16ax_vtbl;
    InterlockedIncrement(&g_h16_ax_refs);
    HRESULT hr = h16ax_qi(&o->ole, riid, ppv);
    h16ax_rl(&o->ole);
    return hr;
}
static IClassFactoryVtbl g_h16ax_cf_vtbl = { h16cf_qi, h16cf_ar, h16cf_rl, h16ax_cf_create, h16cf_lock };
static IClassFactory g_h16ax_cf = { &g_h16ax_cf_vtbl };

static HRESULT load_html_into(IHTMLDocument2 *doc, const char *utf8)
{
    IPersistStreamInit *psi = NULL;
    HRESULT hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
    if (FAILED(hr) || !psi) return hr;
    size_t len = strlen(utf8);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            hr = IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else GlobalFree(hg);
    }
    IPersistStreamInit_Release(psi);
    return hr;
}

static void call_psi_initnew(void *p)
{
    IPersistStreamInit *psi = (IPersistStreamInit *)p;
    IPersistStreamInit_InitNew(psi);
}

static void test_mshtml_activex_seh(void)
{
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H16AxCtrl, (IUnknown *)&g_h16ax_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject H16AxCtrl hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument");
    if (doc) {
        g_h16_ax_refs = 0;
        g_h16_ax_throw_close = 0;
        hr = load_html_into(doc, "<html><body><object id=\"x\" classid=\"clsid:" H16_AX_CLSID_STR "\"></object></body></html>");
        CHECK(SUCCEEDED(hr) && g_h16_ax_refs > 0, "load ActiveX object hr=%#lx refs=%ld", (unsigned long)hr, (long)g_h16_ax_refs);

        IPersistStreamInit *psi = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            g_h16_ax_throw_close = 1;
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_psi_initnew, psi, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "ActiveX close() SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            g_h16_ax_throw_close = 0;
            IPersistStreamInit_Release(psi);
        }
        IHTMLDocument2_Release(doc);
        CHECK(g_h16_ax_refs == 0, "SIB-H16SP-13 mshtml_activex close() leaked AxComState on SEH (refs=%ld, want 0)", (long)g_h16_ax_refs);
    }
    CoRevokeClassObject(reg);
}

/* ==================================================================
 * 6. SIB-H16SP-21: mshtml_script.cpp exec_script SEH leak
 * ================================================================== */
static const CLSID kCLSID_H16Script = { 0xB1601440, 0x7B3D, 0x4E8A, { 0x92, 0x15, 0x3C, 0x6F, 0x4A, 0x81, 0xD2, 0xBB } };
static const GUID kIID_IActiveScript = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef __x86_64__
static const GUID kIID_IActiveScriptParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static volatile LONG g_scr_refs = 0;
static volatile LONG g_scr_throw_parse = 0;
static MockThrowCom g_scr_disp;
static volatile LONG g_scr_ret_disp = 0;

typedef struct H16ScriptObj H16ScriptObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, IUnknown *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, DWORD);
    HRESULT (WINAPI *GetScriptState)(void *, DWORD *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(void *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(void *, LPCOLESTR, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(void *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *InterruptScriptThread)(void *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} H16ASVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} H16ASPVtbl;

struct H16ScriptObj {
    const H16ASVtbl *as_vtbl;
    const H16ASPVtbl *asp_vtbl;
    IUnknown *site;
};

static H16ScriptObj *scr_from_as(void *p)  { return (H16ScriptObj *)p; }
static H16ScriptObj *scr_from_asp(void *p) { return (H16ScriptObj *)((char *)p - offsetof(H16ScriptObj, asp_vtbl)); }

static HRESULT scr_qi_common(H16ScriptObj *s, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    *v = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IActiveScript)) { InterlockedIncrement(&g_scr_refs); *v = &s->as_vtbl; return S_OK; }
    if (IsEqualIID(r, &kIID_IActiveScriptParse)) { InterlockedIncrement(&g_scr_refs); *v = &s->asp_vtbl; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG scr_ar_common(H16ScriptObj *s) { (void)s; return (ULONG)InterlockedIncrement(&g_scr_refs); }
static ULONG scr_rl_common(H16ScriptObj *s)
{
    LONG r = InterlockedDecrement(&g_scr_refs);
    if (r == 0) {
        if (s->site) { IUnknown_Release(s->site); s->site = NULL; }
        free(s);
    }
    return (ULONG)r;
}

static HRESULT WINAPI h16as_qi(void *p, REFIID r, void **v) { return scr_qi_common(scr_from_as(p), r, v); }
static ULONG   WINAPI h16as_ar(void *p) { return scr_ar_common(scr_from_as(p)); }
static ULONG   WINAPI h16as_rl(void *p) { return scr_rl_common(scr_from_as(p)); }
static HRESULT WINAPI h16as_setsite(void *p, IUnknown *site)
{
    H16ScriptObj *s = scr_from_as(p);
    if (s->site) { IUnknown_Release(s->site); s->site = NULL; }
    if (site) { IUnknown_AddRef(site); s->site = site; }
    return S_OK;
}
static HRESULT WINAPI h16as_getsite(void *p, REFIID r, void **v) { (void)p;(void)r; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h16as_setst(void *p, DWORD st) { (void)p;(void)st; return S_OK; }
static HRESULT WINAPI h16as_getst(void *p, DWORD *st) { (void)p; if (st) *st = 1; return S_OK; }
static HRESULT WINAPI h16as_close(void *p)
{
    H16ScriptObj *s = scr_from_as(p);
    if (s->site) { IUnknown_Release(s->site); s->site = NULL; }
    return S_OK;
}
static HRESULT WINAPI h16as_addni(void *p, LPCOLESTR n, DWORD f) { (void)p;(void)n;(void)f; return S_OK; }
static HRESULT WINAPI h16as_addtl(void *p, REFGUID g, DWORD a, DWORD b, DWORD c) { (void)p;(void)g;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI h16as_getdisp(void *p, LPCOLESTR n, IDispatch **d)
{
    (void)p; (void)n;
    if (!d) return E_POINTER;
    *d = NULL;
    if (g_scr_ret_disp) {
        InterlockedIncrement(&g_scr_disp.refs);
        *d = (IDispatch *)&g_scr_disp;
        return S_OK;
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI h16as_getctid(void *p, DWORD *id) { (void)p; if (id) *id = 1; return S_OK; }
static HRESULT WINAPI h16as_gettid(void *p, DWORD w, DWORD *id) { (void)p;(void)w; if (id) *id = 1; return S_OK; }
static HRESULT WINAPI h16as_gettst(void *p, DWORD id, DWORD *st) { (void)p;(void)id; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI h16as_intr(void *p, DWORD id, const EXCEPINFO *e, DWORD f) { (void)p;(void)id;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI h16as_clone(void *p, void **o) { (void)p; if (o) *o = NULL; return E_NOTIMPL; }

static HRESULT WINAPI h16asp_qi(void *p, REFIID r, void **v) { return scr_qi_common(scr_from_asp(p), r, v); }
static ULONG   WINAPI h16asp_ar(void *p) { return scr_ar_common(scr_from_asp(p)); }
static ULONG   WINAPI h16asp_rl(void *p) { return scr_rl_common(scr_from_asp(p)); }
static HRESULT WINAPI h16asp_initnew(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI h16asp_addlet(void *p, LPCOLESTR a, LPCOLESTR b, LPCOLESTR c, LPCOLESTR d, LPCOLESTR e, LPCOLESTR f, DWORD_PTR g, ULONG h, DWORD i, BSTR *j, EXCEPINFO *k)
{ (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k; return E_NOTIMPL; }
static HRESULT WINAPI h16asp_parse(void *p, LPCOLESTR code, LPCOLESTR item, IUnknown *ctx, LPCOLESTR delim, DWORD_PTR cookie, ULONG line, DWORD flags, VARIANT *res, EXCEPINFO *ei)
{
    (void)p;(void)code;(void)item;(void)ctx;(void)delim;(void)cookie;(void)line;(void)flags;(void)res;(void)ei;
    if (g_scr_throw_parse)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static const H16ASVtbl g_h16as_vtbl = {
    h16as_qi, h16as_ar, h16as_rl, h16as_setsite, h16as_getsite, h16as_setst, h16as_getst,
    h16as_close, h16as_addni, h16as_addtl, h16as_getdisp, h16as_getctid, h16as_gettid,
    h16as_gettst, h16as_intr, h16as_clone
};
static const H16ASPVtbl g_h16asp_vtbl = {
    h16asp_qi, h16asp_ar, h16asp_rl, h16asp_initnew, h16asp_addlet, h16asp_parse
};

static HRESULT WINAPI h16scr_cf_create(IClassFactory *p, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    H16ScriptObj *o = (H16ScriptObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->as_vtbl = &g_h16as_vtbl;
    o->asp_vtbl = &g_h16asp_vtbl;
    InterlockedIncrement(&g_scr_refs);
    HRESULT hr = scr_qi_common(o, riid, ppv);
    scr_rl_common(o);
    return hr;
}
static IClassFactoryVtbl g_h16scr_cf_vtbl = { h16cf_qi, h16cf_ar, h16cf_rl, h16scr_cf_create, h16cf_lock };
static IClassFactory g_h16scr_cf = { &g_h16scr_cf_vtbl };

struct scr_call_ctx { IHTMLWindow2 *win; BSTR code; BSTR lang; };
static void call_exec_script(void *p)
{
    struct scr_call_ctx *c = (struct scr_call_ctx *)p;
    VARIANT r;
    VariantInit(&r);
    IHTMLWindow2_execScript(c->win, c->code, c->lang, &r);
    VariantClear(&r);
}

static void test_mshtml_script_seh(void)
{
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TestH16ScriptEngine\\CLSID",
                              0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx TestH16ScriptEngine rc=%ld", rc);
    if (hk) {
        const WCHAR clsid_str[] = L"{B1601440-7B3D-4E8A-9215-3C6F4A81D2BB}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, sizeof(clsid_str));
        RegCloseKey(hk);
    }

    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H16Script, (IUnknown *)&g_h16scr_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject H16Script hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IHTMLDocument2 *doc = NULL;
        hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument (script)");
        if (doc) {
            load_html_into(doc, "<html><body></body></html>");
            IHTMLWindow2 *win = NULL;
            hr = IHTMLDocument2_get_parentWindow(doc, &win);
            CHECK(hr == S_OK && win != NULL, "get_parentWindow");
            if (win) {
                g_scr_refs = 0;
                g_scr_throw_parse = 0;
                mt_init(&g_scr_disp);
                g_scr_ret_disp = 1;
                BSTR bcode = SysAllocString(L"ok");
                BSTR blang = SysAllocString(L"TestH16ScriptEngine");
                VARIANT r;
                VariantInit(&r);
                hr = IHTMLWindow2_execScript(win, bcode, blang, &r);
                CHECK(hr == S_OK && g_scr_refs > 0 && g_scr_disp.refs >= 2,
                      "execScript warmup hr=%#lx refs=%ld disp_refs=%ld", (unsigned long)hr, (long)g_scr_refs, (long)g_scr_disp.refs);
                VariantClear(&r);

                g_scr_throw_parse = 1;
                struct scr_call_ctx ctx = { win, bcode, blang };
                struct seh_node sn = { 0 };
                int caught = h16_seh_call(call_exec_script, &ctx, &sn);
                CHECK(caught == 1 && sn.code == H16_SEH_CODE, "execScript SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
                g_scr_throw_parse = 0;

                SysFreeString(bcode);
                SysFreeString(blang);
                IHTMLWindow2_Release(win);
            }
            /* R1: close_all() SEH inside ScriptDispBox release must still release EngineEntry(s) */
            g_scr_disp.throw_release = 1;
            {
                struct seh_node sn = { 0 };
                int caught = h16_seh_call(call_release_unk, doc, &sn);
                CHECK(caught == 1 && sn.code == H16_SEH_CODE, "mshtml_script close_all ScriptDispBox SEH caught=%d", caught);
            }
            g_scr_disp.throw_release = 0;
            g_scr_ret_disp = 0;
            CHECK(g_scr_disp.refs == 1, "R1 mshtml_script close_all leaked ScriptDispBox (disp_refs=%ld, want 1)", (long)g_scr_disp.refs);
            CHECK(g_scr_refs == 0, "SIB-H16SP-21 mshtml_script exec_script/close_all leaked EngineEntry on SEH (refs=%ld, want 0)", (long)g_scr_refs);
        }
        CoRevokeClassObject(reg);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TestH16ScriptEngine\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TestH16ScriptEngine");
}

/* ==================================================================
 * 7. SIB-H16SP-17: wbemdisp.cpp SWbemPrivilegeSet::Add
 * ================================================================== */
static const CLSID kCLSID_SWbemLocator = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };

static HRESULT disp_get_prop(IDispatch *d, LPCOLESTR name, VARIANT *out)
{
    DISPID id = -1;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, LOCALE_NEUTRAL, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_NEUTRAL, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}

static void test_wbemdisp_priv_add(void)
{
    IDispatch *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance SWbemLocator hr=%#lx", (unsigned long)hr);
    if (!loc) return;

    VARIANT vsec;
    hr = disp_get_prop(loc, L"Security_", &vsec);
    CHECK(hr == S_OK && vsec.vt == VT_DISPATCH && vsec.pdispVal, "SWbemLocator.Security_ hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && vsec.vt == VT_DISPATCH && vsec.pdispVal) {
        VARIANT vprivs;
        hr = disp_get_prop(vsec.pdispVal, L"Privileges", &vprivs);
        CHECK(hr == S_OK && vprivs.vt == VT_DISPATCH && vprivs.pdispVal, "Security_.Privileges hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && vprivs.vt == VT_DISPATCH && vprivs.pdispVal) {
            DISPID add_id = -1;
            LPOLESTR nm = (LPOLESTR)L"Add";
            hr = IDispatch_GetIDsOfNames(vprivs.pdispVal, &IID_NULL, &nm, 1, LOCALE_NEUTRAL, &add_id);
            CHECK(hr == S_OK, "Privileges.Add DISPID");
            if (hr == S_OK) {
                VARIANT args[2];
                VariantInit(&args[0]);
                VariantInit(&args[1]);
                args[0].vt = VT_BOOL; args[0].boolVal = VARIANT_TRUE;
                args[1].vt = VT_I4;   args[1].lVal = 19; /* wbemPrivilegeShutdown */
                DISPPARAMS dp = { args, NULL, 2, 0 };
                VARIANT res;
                VariantInit(&res);
                hr = IDispatch_Invoke(vprivs.pdispVal, add_id, &IID_NULL, LOCALE_NEUTRAL, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL, "SWbemPrivilegeSet::Add hr=%#lx", (unsigned long)hr);
                VariantClear(&res);

                VARIANT vcnt;
                hr = disp_get_prop(vprivs.pdispVal, L"Count", &vcnt);
                CHECK(hr == S_OK && vcnt.vt == VT_I4 && vcnt.lVal == 1, "SWbemPrivilegeSet.Count=%ld", (long)vcnt.lVal);
                VariantClear(&vcnt);
            }
            VariantClear(&vprivs);
        }
        VariantClear(&vsec);
    }
    IDispatch_Release(loc);
}

/* ==================================================================
 * 8. SIB-H16W-49 & SIB-H16W-39: NX callback probes (user32 & combase)
 * ================================================================== */
typedef LRESULT (WINAPI *pWNDPROC_CALLBACK_t)(HWND, UINT, WPARAM, LPARAM);
struct wndcb_ctx { pWNDPROC_CALLBACK_t fn; HWND hw; LRESULT ret; DWORD err; };
static void call_wndproc_cb(void *p)
{
    struct wndcb_ctx *c = (struct wndcb_ctx *)p;
    SetLastError(0);
    c->ret = c->fn(c->hw, WM_USER + 7, 1, 2);
    c->err = GetLastError();
}

typedef struct {
    void *const *pProxyVtblList;
    void *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} H16_ProxyFileInfo;

typedef BOOL (WINAPI *pNdrpFindInterface_t)(const H16_ProxyFileInfo **, const GUID *, const H16_ProxyFileInfo **, LONG *);
struct ndr_ctx { pNdrpFindInterface_t fn; const H16_ProxyFileInfo **list; BOOL ret; };
static void call_ndr_find(void *p)
{
    struct ndr_ctx *c = (struct ndr_ctx *)p;
    const H16_ProxyFileInfo *out_info = NULL;
    LONG idx = 0;
    c->ret = c->fn(c->list, &IID_IUnknown, &out_info, &idx);
}

static void test_nx_callback_probes(void)
{
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc PAGE_READWRITE");
    if (!nx) return;
    nx[0] = 0xC3; /* ret */

    /* SIB-H16W-49: user32!WNDPROC_CALLBACK */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pWNDPROC_CALLBACK_t pCb = (pWNDPROC_CALLBACK_t)(void *)GetProcAddress(u32, "WNDPROC_CALLBACK");
    CHECK(pCb != NULL, "user32!WNDPROC_CALLBACK export");
    if (pCb) {
        HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindowExW STATIC");
        if (hw) {
            LONG_PTR orig = SetWindowLongPtrW(hw, GWLP_WNDPROC, (LONG_PTR)nx);
            struct wndcb_ctx ctx = { pCb, hw, -1, 0 };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_wndproc_cb, &ctx, &sn);
            SetWindowLongPtrW(hw, GWLP_WNDPROC, orig);
            DestroyWindow(hw);
            CHECK(caught == 0 && ctx.ret == 0 && ctx.err == ERROR_NOACCESS,
                  "SIB-H16W-49 WNDPROC_CALLBACK on NX WNDPROC: caught=%d code=%#lx ret=%Id err=%lu (want 0/0/998)",
                  caught, (unsigned long)sn.code, (intptr_t)ctx.ret, (unsigned long)ctx.err);
        }
    }

    /* SIB-H16W-39: combase!NdrpFindInterface pIIDLookupRtn */
    HMODULE cb = LoadLibraryA("combase.dll");
    pNdrpFindInterface_t pFind = cb ? (pNdrpFindInterface_t)(void *)GetProcAddress(cb, "NdrpFindInterface") : NULL;
    CHECK(pFind != NULL, "combase!NdrpFindInterface export");
    if (pFind) {
        H16_ProxyFileInfo info;
        memset(&info, 0, sizeof(info));
        info.pIIDLookupRtn = nx;
        const H16_ProxyFileInfo *list[2] = { &info, NULL };
        struct ndr_ctx ctx = { pFind, list, TRUE };
        struct seh_node sn = { 0 };
        int caught = h16_seh_call(call_ndr_find, &ctx, &sn);
        CHECK(caught == 0 && ctx.ret == FALSE,
              "SIB-H16W-39 NdrpFindInterface on NX pIIDLookupRtn: caught=%d ret=%d", caught, (int)ctx.ret);
    }

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* ==================================================================
 * 9. SIB-H16SA-1/6/16: gethostname -> tt_fp::dns_host_name()
 * ================================================================== */
#define SPOOF_DNS_A "SPOOF-DNS-H16-1440"
#define SPOOF_DNS_W L"SPOOF-DNS-H16-1440"
#define SPOOF_NB_W  L"SPOOF-NB-H16"

typedef struct {
    ULONG  Flags;
    ULONG  OptionId;
    BOOL   IsVendor;
    LPBYTE Data;
    DWORD  nBytesData;
} H16_DHCPCAPI_PARAMS;

typedef struct {
    ULONG nParams;
    H16_DHCPCAPI_PARAMS *Params;
} H16_DHCPCAPI_PARAMS_ARRAY;

static int run_child_host_checks(void)
{
    /* 9a. SIB-H16SA-16: wtsapi32!WTSOpenServerA must accept tt_fp::dns_host_name() */
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary wtsapi32.dll");
    if (wts) {
        typedef HANDLE (WINAPI *open_t)(LPSTR);
        typedef void   (WINAPI *close_t)(HANDLE);
        open_t pOpen = (open_t)(void *)GetProcAddress(wts, "WTSOpenServerA");
        close_t pClose = (close_t)(void *)GetProcAddress(wts, "WTSCloseServer");
        CHECK(pOpen && pClose, "WTSOpenServerA/WTSCloseServer exports");
        if (pOpen && pClose) {
            HANDLE h = pOpen((LPSTR)SPOOF_DNS_A);
            DWORD le = GetLastError();
            CHECK(h != NULL, "SIB-H16SA-16 WTSOpenServerA(dns_host_name='%s') failed err=%lu", SPOOF_DNS_A, (unsigned long)le);
            if (h) pClose(h);
        }
    }

    /* 9b. SIB-H16SA-6: dhcpcsvc!DhcpRequestParams OPT_HOST_NAME (12) must return tt_fp::dns_host_name() */
    HMODULE dh = LoadLibraryA("dhcpcsvc.dll");
    CHECK(dh != NULL, "LoadLibrary dhcpcsvc.dll");
    if (dh) {
        typedef DWORD (WINAPI *init_t)(LPDWORD);
        typedef DWORD (WINAPI *req_t)(DWORD, LPVOID, LPWSTR, LPVOID, H16_DHCPCAPI_PARAMS_ARRAY, H16_DHCPCAPI_PARAMS_ARRAY, LPBYTE, LPDWORD, LPWSTR);
        init_t pInit = (init_t)(void *)GetProcAddress(dh, "DhcpCApiInitialize");
        req_t pReq = (req_t)(void *)GetProcAddress(dh, "DhcpRequestParams");
        CHECK(pInit && pReq, "DhcpCApiInitialize/DhcpRequestParams exports");
        if (pInit && pReq) {
            DWORD ver = 0;
            pInit(&ver);
            /* Find loopback adapter name via GetAdaptersAddresses or GetIfTable2 */
            WCHAR adapter_w[128] = L"lo";
            ULONG bufsz = 0;
            if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &bufsz) == ERROR_BUFFER_OVERFLOW && bufsz > 0) {
                PIP_ADAPTER_ADDRESSES aa = (PIP_ADAPTER_ADDRESSES)malloc(bufsz);
                if (aa) {
                    if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, aa, &bufsz) == ERROR_SUCCESS && aa->AdapterName) {
                        MultiByteToWideChar(CP_ACP, 0, aa->AdapterName, -1, adapter_w, 127);
                    }
                    free(aa);
                }
            }
            H16_DHCPCAPI_PARAMS p_host;
            memset(&p_host, 0, sizeof(p_host));
            p_host.OptionId = 12; /* OPTION_HOST_NAME */
            H16_DHCPCAPI_PARAMS_ARRAY send_arr = { 0, NULL };
            H16_DHCPCAPI_PARAMS_ARRAY recv_arr = { 1, &p_host };
            BYTE buf[512] = { 0 };
            DWORD bsz = sizeof(buf);
            DWORD rc = pReq(2 /* DHCPCAPI_REQUEST_SYNCHRONOUS */, NULL, adapter_w, NULL, send_arr, recv_arr, buf, &bsz, NULL);
            char got[128] = { 0 };
            if (rc == ERROR_SUCCESS && p_host.Data && p_host.nBytesData > 0) {
                DWORD n = p_host.nBytesData < sizeof(got) - 1 ? p_host.nBytesData : (DWORD)(sizeof(got) - 1);
                memcpy(got, p_host.Data, n);
            }
            CHECK(rc == ERROR_SUCCESS && strcmp(got, SPOOF_DNS_A) == 0,
                  "SIB-H16SA-6 DhcpRequestParams(OPT_HOST_NAME) rc=%lu got='%s' want='%s'",
                  (unsigned long)rc, got, SPOOF_DNS_A);
        }
    }

    /* 9c. SIB-H16SA-1: hostname.exe must print tt_fp::dns_host_name() */
    {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe for hostname.exe");
        if (rd && wr) {
            SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOW si;
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = wr;
            si.hStdError = wr;
            PROCESS_INFORMATION pi;
            memset(&pi, 0, sizeof(pi));
            WCHAR cmd[] = L"hostname.exe";
            BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CloseHandle(wr);
            CHECK(ok != FALSE, "CreateProcessW hostname.exe err=%lu", (unsigned long)GetLastError());
            char out[128] = { 0 };
            DWORD got = 0;
            if (ok) {
                DWORD n = 0;
                while (got < sizeof(out) - 1 && ReadFile(rd, out + got, (DWORD)(sizeof(out) - 1 - got), &n, NULL) && n > 0)
                    got += n;
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            CloseHandle(rd);
            while (got > 0 && (out[got - 1] == '\r' || out[got - 1] == '\n')) out[--got] = '\0';
            CHECK(strcmp(out, SPOOF_DNS_A) == 0,
                  "SIB-H16SA-1 hostname.exe got='%s' want='%s'", out, SPOOF_DNS_A);
        }
    }

    return g_fails ? 1 : 0;
}

static void test_host_spoof_child(void)
{
    const WCHAR *tcp_key = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    const WCHAR *nb_key  = L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName";
    WCHAR old_dns[128] = { 0 }, old_nb[128] = { 0 };
    DWORD old_dns_sz = sizeof(old_dns), old_nb_sz = sizeof(old_nb);
    DWORD old_dns_ty = 0, old_nb_ty = 0;
    BOOL had_dns = FALSE, had_nb = FALSE;

    HKEY hk_tcp = NULL, hk_nb = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, tcp_key, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk_tcp, NULL) == ERROR_SUCCESS) {
        had_dns = (RegQueryValueExW(hk_tcp, L"Hostname", NULL, &old_dns_ty, (BYTE *)old_dns, &old_dns_sz) == ERROR_SUCCESS);
        RegSetValueExW(hk_tcp, L"Hostname", 0, REG_SZ, (const BYTE *)SPOOF_DNS_W, sizeof(SPOOF_DNS_W));
    }
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, nb_key, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk_nb, NULL) == ERROR_SUCCESS) {
        had_nb = (RegQueryValueExW(hk_nb, L"ComputerName", NULL, &old_nb_ty, (BYTE *)old_nb, &old_nb_sz) == ERROR_SUCCESS);
        RegSetValueExW(hk_nb, L"ComputerName", 0, REG_SZ, (const BYTE *)SPOOF_NB_W, sizeof(SPOOF_NB_W));
    }

    WCHAR self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR cmd[MAX_PATH + 32];
    wsprintfW(cmd, L"\"%ls\" --child-host", self);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok != FALSE, "spawn --child-host err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "child-host failed wait=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
    }

    if (hk_tcp) {
        if (had_dns) RegSetValueExW(hk_tcp, L"Hostname", 0, old_dns_ty, (const BYTE *)old_dns, old_dns_sz);
        else RegDeleteValueW(hk_tcp, L"Hostname");
        RegCloseKey(hk_tcp);
    }
    if (hk_nb) {
        if (had_nb) RegSetValueExW(hk_nb, L"ComputerName", 0, old_nb_ty, (const BYTE *)old_nb, old_nb_sz);
        else RegDeleteValueW(hk_nb, L"ComputerName");
        RegCloseKey(hk_nb);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-host") == 0)
        return run_child_host_checks();

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    test_qmgr_seh_and_alloc();
    test_wsd_seh_leaks();
    test_activeds_seh_leaks();
    test_atl_seh_leaks();
    test_mshtml_activex_seh();
    test_mshtml_script_seh();
    test_wbemdisp_priv_add();
    test_nx_callback_probes();
    test_host_spoof_child();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H16_SIB_SP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SIB_SP_1440 OK\n");
    return 0;
}
