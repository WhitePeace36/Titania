/* Hunt-15 P5B Web/Scripting Classes regression test:
 *   H15L-1  (P1): MonProtSink::ReportData readers_.enter() UnwindUndo (no self-deadlock) + ctor AddRef leak
 *   H15L-10 (P1): ProtocolObj SinkSub / StartEx AppCall + BSTR SEH unwind
 *   H15L-12 (P1): SAXXMLReaderObj / SAXAttributesObj / MXWriterObj SelfPin + SEH unwind leaks
 *   H15L-13 (P1): DictionaryObj adopt_var OOM null checks
 *   H15L-14 (P1): tt_p2_web_find_schema_decl build_som_model null check
 *   H15L-17 (P1): p2_web_mshtml_classes SelfPin across guest AppCalls
 *   H15L-18 (P1): p2_web_mshtml_classes SEH unwind leaks & http_continue unwind
 *   H15L-19 (P1): script_extract_run_args SafeArrayAccessData UnwindUndo (no cLocks leak)
 *   H15L-20 (P1): ActiveScript / ScriptControl / Dictionary / XMLParser / HHCtrl / MsitMoniker SelfPin, SEH leaks & race
 *   H15L-32 (P2): FileTextStreamObj / ProtocolObj fallible TryBuf allocations
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#define H15_EXC 0xE0001515u

/* ==== Real SEH __try/__except wrapper (x64 & i386, triggers RtlUnwindEx/RtlUnwind) ==== */
struct seh_node {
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H15_EXC) return ExceptionContinueSearch;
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
    if (r->ExceptionCode != H15_EXC) return ExceptionContinueSearch;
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

/* ==== Common GUIDs ==== */
static const GUID kCLSID_HTMLDocument     = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_HTMLPopup        = { 0x3050F667, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_CDwnBindInfo     = { 0x3050F3C2, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_CUri             = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C,0xCE,0xCD,0x47,0xC2,0x43,0x0C } };
static const GUID kCLSID_DeCompMimeFilter = { 0x8F6B0360, 0xB80D, 0x11D0, { 0xA9,0xB3,0x00,0x60,0x97,0x94,0x23,0x11 } };
static const GUID kCLSID_AboutProtocol    = { 0x3050F406, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_FileProtocol     = { 0x79EAC9E7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kCLSID_ScriptControl    = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kCLSID_JScript          = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID kCLSID_Dictionary       = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kCLSID_FileSystemObject = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89,0x40,0x00,0xA0,0xC9,0x05,0x42,0x28 } };
static const GUID kCLSID_SAXXMLReader60   = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_SAXAttributes60  = { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_MXXMLWriter60    = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_XMLParser30      = { 0xF5078F31, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID kCLSID_HHCtrl           = { 0x52A2AAAE, 0x085D, 0x4187, { 0x97,0xEA,0x8C,0x30,0xDB,0x99,0x04,0x36 } };
static const GUID kCLSID_MSITStore        = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4,0xCC,0x00,0x00,0xF8,0x01,0x49,0xF6 } };

static const GUID kIID_NULL               = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID kIID_IObjectWithSite    = { 0xFC4801A3, 0x2BA9, 0x11CF, { 0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52 } };
static const GUID kIID_IScriptControl     = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IDictionary        = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kIID_ISAXXMLReader      = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kIID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID kIID_ISAXAttributes     = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91,0xEA,0x44,0x66,0xCE,0x2F,0x25,0xC9 } };
static const GUID kIID_IMXAttributes      = { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E,0xD8,0x77,0xAB,0x1C,0x5E,0x72,0x62 } };
static const GUID kIID_IMXWriter          = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };
static const GUID kIID_IXMLParser         = { 0xD242361E, 0x51A0, 0x11D2, { 0x9C,0xAF,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
static const GUID kIID_IInternetProtocolEx = { 0xC7A98E66, 0x1010, 0x492C, { 0xA1,0xC8,0xC8,0x09,0xE1,0xF7,0x59,0x05 } };
static const GUID kIID_IInternetProtocol  = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocolSink = { 0x79EAC9E5, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IFileSystem3       = { 0x2A0B9D10, 0x4B87, 0x11D3, { 0xA9,0x7A,0x00,0x10,0x4B,0x36,0x5C,0x9F } };
static const GUID kIID_IConnectionPointContainer = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IPropertyNotifySink = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kCLSID_MockH15Proto     = { 0x15151515, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x15,0x01 } };

/* ============================================================================
 * 1. H15L-1: MonProtSink::ReportData SEH self-deadlock + attach_proto SEH
 * ============================================================================ */
typedef struct MockProtoEx {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_addref;
    int throw_on_read;
    int read_called;
} MockProtoEx;

static HRESULT WINAPI mp_qi(void *iface, REFIID riid, void **ppv)
{
    MockProtoEx *m = (MockProtoEx *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocol) ||
        IsEqualIID(riid, &kIID_IInternetProtocolEx)) {
        InterlockedIncrement(&m->refs);
        *ppv = m;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(void *iface)
{
    MockProtoEx *m = (MockProtoEx *)iface;
    if (m->throw_on_addref) {
        m->throw_on_addref = 0;
        RaiseException(H15_EXC, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mp_release(void *iface)
{
    MockProtoEx *m = (MockProtoEx *)iface;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI mp_start(void *iface, LPCWSTR url, IInternetProtocolSink *sink,
                               IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    (void)iface; (void)url; (void)sink; (void)bi; (void)grf; (void)res;
    return S_OK;
}
static HRESULT WINAPI mp_continue(void *i, PROTOCOLDATA *pd) { (void)i; (void)pd; return S_OK; }
static HRESULT WINAPI mp_abort(void *i, HRESULT r, DWORD o) { (void)i; (void)r; (void)o; return S_OK; }
static HRESULT WINAPI mp_terminate(void *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI mp_suspend(void *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI mp_resume(void *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI mp_read(void *iface, void *pv, ULONG cb, ULONG *pcb)
{
    MockProtoEx *m = (MockProtoEx *)iface;
    (void)pv; (void)cb;
    m->read_called++;
    if (m->throw_on_read) RaiseException(H15_EXC, 0, 0, NULL);
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT WINAPI mp_seek(void *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n)
{ (void)i; (void)m; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mp_lock(void *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI mp_unlock(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI mp_start_ex(void *iface, IUri *uri, IInternetProtocolSink *sink,
                                  IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    (void)iface; (void)uri; (void)bi; (void)grf; (void)res;
    if (sink) sink->lpVtbl->ReportData(sink, BSCF_FIRSTDATANOTIFICATION, 16, 16);
    return S_OK;
}

static const void *const g_mp_vtbl[14] = {
    (void *)mp_qi, (void *)mp_addref, (void *)mp_release,
    (void *)mp_start, (void *)mp_continue, (void *)mp_abort, (void *)mp_terminate,
    (void *)mp_suspend, (void *)mp_resume, (void *)mp_read, (void *)mp_seek,
    (void *)mp_lock, (void *)mp_unlock, (void *)mp_start_ex
};

typedef struct MockProtoCF {
    const void *lpVtbl;
    volatile LONG refs;
    MockProtoEx *proto;
} MockProtoCF;

static HRESULT WINAPI mcf_qi(void *i, REFIID riid, void **ppv)
{
    MockProtoCF *c = (MockProtoCF *)i;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&c->refs); *ppv = c; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockProtoCF *)i)->refs); }
static ULONG WINAPI mcf_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockProtoCF *)i)->refs); }
static HRESULT WINAPI mcf_ci(void *i, IUnknown *outer, REFIID riid, void **ppv)
{
    MockProtoCF *c = (MockProtoCF *)i;
    (void)outer;
    return mp_qi(c->proto, riid, ppv);
}
static HRESULT WINAPI mcf_ls(void *i, BOOL f) { (void)i; (void)f; return S_OK; }
static const void *const g_mcf_vtbl[5] = {
    (void *)mcf_qi, (void *)mcf_ar, (void *)mcf_rl, (void *)mcf_ci, (void *)mcf_ls
};

struct H15L1Arg {
    IPersistMoniker *pm;
    IMoniker *mk;
    IBindCtx *bc;
    int caught;
};
static void h15l1_load_fn(void *p)
{
    struct H15L1Arg *a = (struct H15L1Arg *)p;
    a->pm->lpVtbl->Load(a->pm, FALSE, a->mk, a->bc, 0);
}
static DWORD WINAPI h15l1_thread(void *p)
{
    struct H15L1Arg *a = (struct H15L1Arg *)p;
    struct seh_node sn = {0};
    a->caught = seh_call(h15l1_load_fn, a, &sn);
    return 0;
}

static void test_h15l_1_monprotsink(void)
{
    HMODULE hm_urlmon = LoadLibraryW(L"urlmon.dll");
    typedef HRESULT (WINAPI *pfn_cigs)(DWORD, IInternetSession **, DWORD);
    typedef HRESULT (WINAPI *pfn_cum)(IMoniker *, LPCWSTR, IMoniker **);
    pfn_cigs pCoInternetGetSession = hm_urlmon ? (pfn_cigs)GetProcAddress(hm_urlmon, "CoInternetGetSession") : NULL;
    pfn_cum pCreateURLMoniker = hm_urlmon ? (pfn_cum)GetProcAddress(hm_urlmon, "CreateURLMoniker") : NULL;
    CHECK(pCoInternetGetSession && pCreateURLMoniker, "urlmon exports");
    if (!pCoInternetGetSession || !pCreateURLMoniker) return;

    IInternetSession *sess = NULL;
    HRESULT hr = pCoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=%#lx", (unsigned long)hr);
    if (!sess) return;

    MockProtoEx proto = { g_mp_vtbl, 1, 0, 1, 0 };
    MockProtoCF cf = { g_mcf_vtbl, 1, &proto };
    hr = sess->lpVtbl->RegisterNameSpace(sess, (IClassFactory *)&cf, &kCLSID_MockH15Proto, L"http", 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) { sess->lpVtbl->Release(sess); return; }

    IPersistMoniker *pm = NULL;
    IMoniker *mk = NULL;
    IBindCtx *bc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistMoniker, (void **)&pm);
    CHECK(hr == S_OK && pm != NULL, "CoCreateInstance(HTMLDocument IPersistMoniker) hr=%#lx", (unsigned long)hr);
    hr = pCreateURLMoniker(NULL, L"http://h15l1.local/test.html", &mk);
    CHECK(hr == S_OK && mk != NULL, "CreateURLMoniker hr=%#lx", (unsigned long)hr);
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=%#lx", (unsigned long)hr);

    if (pm && mk && bc) {
        /* 1a: ReportData -> proto->Read() raises SEH -> must NOT self-deadlock in MonProtSink::detach_proto */
        struct H15L1Arg arg = { pm, mk, bc, 0 };
        HANDLE th = CreateThread(NULL, 0, h15l1_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread h15l1");
        if (th) {
            DWORD w = WaitForSingleObject(th, 2000);
            CHECK(w == WAIT_OBJECT_0, "H15L-1 MonProtSink::ReportData SEH self-deadlocked (wait=%lu)", (unsigned long)w);
            if (w == WAIT_OBJECT_0) {
                CHECK(arg.caught == 1 && proto.read_called >= 1, "H15L-1 caught=%d read_called=%d", arg.caught, proto.read_called);
            } else {
                TerminateThread(th, 1);
            }
            CloseHandle(th);
        }

        /* 1b: Subsequent non-throwing Load succeeds cleanly (HTMLDocument not wedged after ReportData SEH) */
        proto.throw_on_read = 0;
        proto.throw_on_addref = 0;
        proto.read_called = 0;
        hr = pm->lpVtbl->Load(pm, FALSE, mk, bc, 0);
        CHECK(hr == S_OK && proto.read_called >= 1, "H15L-1 post-SEH Load hr=%#lx read=%d", (unsigned long)hr, proto.read_called);
    }

    if (bc) bc->lpVtbl->Release(bc);
    if (mk) mk->lpVtbl->Release(mk);
    if (pm) pm->lpVtbl->Release(pm);
    sess->lpVtbl->UnregisterNameSpace(sess, (IClassFactory *)&cf, L"http");
    sess->lpVtbl->Release(sess);
}

/* ============================================================================
 * 2. H15L-10 / H15L-17 / H15L-18: p2_web_mshtml_classes SelfPin, AppCall & SEH leaks
 * ============================================================================ */
typedef struct MockSiteUnk {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_qi;
    int throw_on_addref;
    IUnknown *release_target;
} MockSiteUnk;

static HRESULT WINAPI msu_qi(void *i, REFIID riid, void **ppv)
{
    MockSiteUnk *m = (MockSiteUnk *)i;
    if (m->release_target) {
        IUnknown *t = m->release_target; m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->throw_on_qi) { m->throw_on_qi = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    if (IsEqualIID(riid, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *ppv = m; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msu_ar(void *i)
{
    MockSiteUnk *m = (MockSiteUnk *)i;
    if (m->release_target) {
        IUnknown *t = m->release_target; m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->throw_on_addref) { m->throw_on_addref = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI msu_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockSiteUnk *)i)->refs); }
static const void *const g_msu_vtbl[3] = { (void *)msu_qi, (void *)msu_ar, (void *)msu_rl };

/* Mock IInternetProtocolSink */
typedef struct MockProtSink {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_report_data;
    int throw_on_report_prog;
    IUnknown *release_target;
} MockProtSink;

static HRESULT WINAPI mps_qi(void *i, REFIID riid, void **ppv)
{
    MockProtSink *m = (MockProtSink *)i;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocolSink)) {
        InterlockedIncrement(&m->refs); *ppv = m; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mps_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockProtSink *)i)->refs); }
static ULONG WINAPI mps_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockProtSink *)i)->refs); }
static HRESULT WINAPI mps_switch(void *i, PROTOCOLDATA *pd) { (void)i; (void)pd; return S_OK; }
static HRESULT WINAPI mps_rp(void *i, ULONG c, LPCWSTR s)
{
    MockProtSink *m = (MockProtSink *)i; (void)c; (void)s;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_report_prog) { m->throw_on_report_prog = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI mps_rd(void *i, DWORD f, ULONG p, ULONG mx)
{
    MockProtSink *m = (MockProtSink *)i; (void)f; (void)p; (void)mx;
    if (m->throw_on_report_data) { m->throw_on_report_data = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI mps_rr(void *i, HRESULT h, DWORD e, LPCWSTR s)
{ (void)i; (void)h; (void)e; (void)s; return S_OK; }
static const void *const g_mps_vtbl[7] = {
    (void *)mps_qi, (void *)mps_ar, (void *)mps_rl,
    (void *)mps_switch, (void *)mps_rp, (void *)mps_rd, (void *)mps_rr
};

/* Mock IUri (only slots 0..2 + 7 GetAbsoluteUri + 18 GetRawUri needed) */
typedef struct MockUri {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_raw;
} MockUri;
static HRESULT WINAPI mu_qi(void *i, REFIID r, void **p)
{ (void)r; InterlockedIncrement(&((MockUri *)i)->refs); *p = i; return S_OK; }
static ULONG WINAPI mu_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockUri *)i)->refs); }
static ULONG WINAPI mu_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockUri *)i)->refs); }
static HRESULT WINAPI mu_stub(void *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI mu_get_raw(void *i, BSTR *out)
{
    MockUri *m = (MockUri *)i;
    if (m->throw_on_raw) { m->throw_on_raw = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    *out = SysAllocString(L"about:blank");
    return S_OK;
}
static const void *const g_mu_vtbl[20] = {
    (void *)mu_qi, (void *)mu_ar, (void *)mu_rl,
    (void *)mu_stub, (void *)mu_stub, (void *)mu_stub, (void *)mu_stub,
    (void *)mu_get_raw, (void *)mu_stub, (void *)mu_stub, (void *)mu_stub,
    (void *)mu_stub, (void *)mu_stub, (void *)mu_stub, (void *)mu_stub,
    (void *)mu_stub, (void *)mu_stub, (void *)mu_stub, (void *)mu_get_raw,
    (void *)mu_stub
};

/* Mock IOleClientSite + IOleContainer for OleObjectSub::Close */
typedef struct MockOleCont {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_lock;
    IUnknown *release_target;
} MockOleCont;
static HRESULT WINAPI moc_qi(void *i, REFIID r, void **p) { (void)r; InterlockedIncrement(&((MockOleCont *)i)->refs); *p = i; return S_OK; }
static ULONG WINAPI moc_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockOleCont *)i)->refs); }
static ULONG WINAPI moc_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockOleCont *)i)->refs); }
static HRESULT WINAPI moc_parse(void *i, IBindCtx *b, LPOLESTR n, ULONG *e, IMoniker **m) { (void)i;(void)b;(void)n;(void)e;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI moc_enum(void *i, DWORD f, IEnumUnknown **e) { (void)i;(void)f;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI moc_lock(void *i, BOOL f)
{
    MockOleCont *m = (MockOleCont *)i; (void)f;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_lock) { m->throw_on_lock = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return S_OK;
}
static const void *const g_moc_vtbl[6] = {
    (void *)moc_qi, (void *)moc_ar, (void *)moc_rl, (void *)moc_parse, (void *)moc_enum, (void *)moc_lock
};

typedef struct MockClientSite {
    const void *lpVtbl;
    volatile LONG refs;
    MockOleCont *cont;
} MockClientSite;
static HRESULT WINAPI mcs_qi(void *i, REFIID r, void **p)
{
    MockClientSite *m = (MockClientSite *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleClientSite)) {
        InterlockedIncrement(&m->refs); *p = m; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcs_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockClientSite *)i)->refs); }
static ULONG WINAPI mcs_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockClientSite *)i)->refs); }
static HRESULT WINAPI mcs_save(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI mcs_getmk(void *i, DWORD a, DWORD b, IMoniker **m) { (void)i;(void)a;(void)b;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mcs_getcont(void *i, IOleContainer **pp)
{
    MockClientSite *m = (MockClientSite *)i;
    InterlockedIncrement(&m->cont->refs);
    *pp = (IOleContainer *)m->cont;
    return S_OK;
}
static const void *const g_mcs_vtbl[6] = {
    (void *)mcs_qi, (void *)mcs_ar, (void *)mcs_rl, (void *)mcs_save, (void *)mcs_getmk, (void *)mcs_getcont
};

/* Minimal IObjectWithSite vtable */
typedef struct IOWS_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSite)(void *, IUnknown *);
    HRESULT (WINAPI *GetSite)(void *, REFIID, void **);
} IOWS_Vtbl;
typedef struct IOWS { IOWS_Vtbl *lpVtbl; } IOWS;

static void call_sink_rd(void *p)
{
    IInternetProtocolSink *s = (IInternetProtocolSink *)p;
    s->lpVtbl->ReportData(s, 1, 10, 10);
}
static void call_startex_uri(void *p)
{
    void **a = (void **)p;
    IInternetProtocolEx *pr = (IInternetProtocolEx *)a[0];
    IUri *uri = (IUri *)a[1];
    IInternetProtocolSink *sink = (IInternetProtocolSink *)a[2];
    pr->lpVtbl->StartEx(pr, uri, sink, NULL, 0, 0);
}
static void call_getsite(void *p)
{
    IOWS *ows = (IOWS *)p;
    void *out = NULL;
    ows->lpVtbl->GetSite(ows, &IID_IUnknown, &out);
}
static void call_ole_close(void *p)
{
    IOleObject *oo = (IOleObject *)p;
    oo->lpVtbl->Close(oo, 0);
}

static void test_h15l_10_17_18_mshtml_classes(void)
{
    /* H15L-10 & H15L-18: DeCompMimeFilter SinkSub::ReportData AppCall + shared_ptr SEH unwind */
    IInternetProtocol *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DeCompMimeFilter, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance(DeCompMimeFilter) hr=%#lx", (unsigned long)hr);
    if (flt) {
        IInternetProtocolSink *flt_sink = NULL;
        hr = flt->lpVtbl->QueryInterface(flt, &kIID_IInternetProtocolSink, (void **)&flt_sink);
        CHECK(hr == S_OK && flt_sink != NULL, "DeCompMimeFilter QI Sink hr=%#lx", (unsigned long)hr);
        if (flt_sink) {
            MockProtSink ms = { g_mps_vtbl, 1, 1, 0, NULL };
            hr = flt->lpVtbl->Start(flt, L"http://example.invalid/", (IInternetProtocolSink *)&ms, NULL, 0, 0);
            CHECK(hr == S_OK && ms.refs == 2, "DeCompMimeFilter Start hr=%#lx refs=%ld", (unsigned long)hr, (long)ms.refs);
            struct seh_node sn = {0};
            int c = seh_call(call_sink_rd, flt_sink, &sn);
            CHECK(c == 1, "H15L-10 SinkSub::ReportData SEH caught=%d", c);
            flt->lpVtbl->Terminate(flt, 0);
            CHECK(ms.refs == 1, "H15L-18 SinkSub::ReportData leaked filter_sink ref: refs=%ld", (long)ms.refs);
            flt_sink->lpVtbl->Release(flt_sink);
        }
        flt->lpVtbl->Release(flt);
    }

    /* H15L-10 & H15L-17: AboutProtocol StartEx AppCall + SelfPin */
    IInternetProtocolEx *ap = NULL;
    hr = CoCreateInstance(&kCLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocolEx, (void **)&ap);
    CHECK(hr == S_OK && ap != NULL, "CoCreateInstance(AboutProtocol) hr=%#lx", (unsigned long)hr);
    if (ap) {
        MockUri muri = { g_mu_vtbl, 1, 1 };
        void *args[3] = { ap, &muri, NULL };
        struct seh_node sn = {0};
        int c = seh_call(call_startex_uri, args, &sn);
        CHECK(c == 1, "H15L-10 StartEx GetRawUri SEH caught=%d", c);

        /* Self-releasing sink in Start -> SelfPin keeps ProtocolObj alive */
        MockProtSink ms2 = { g_mps_vtbl, 1, 0, 0, (IUnknown *)ap };
        hr = ap->lpVtbl->Start(ap, L"about:blank", (IInternetProtocolSink *)&ms2, NULL, 0, 0);
        CHECK(hr == S_OK && ms2.release_target == NULL, "H15L-17 ProtocolObj::Start SelfPin hr=%#lx", (unsigned long)hr);
        /* ap was already released by callback; do not release again */
    }

    /* H15L-17 & H15L-18: HtmlDocumentObj SafeSiteSub::SetSite SelfPin + GetSite SEH leak */
    IOWS *ows = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite, (void **)&ows);
    CHECK(hr == S_OK && ows != NULL, "CoCreateInstance(HTMLDocument IOWS) hr=%#lx", (unsigned long)hr);
    if (ows) {
        MockSiteUnk site = { g_msu_vtbl, 1, 1, 0, NULL };
        hr = ows->lpVtbl->SetSite(ows, (IUnknown *)&site);
        CHECK(hr == S_OK && site.refs == 2, "SetSite hr=%#lx refs=%ld", (unsigned long)hr, (long)site.refs);
        struct seh_node sn = {0};
        int c = seh_call(call_getsite, ows, &sn);
        CHECK(c == 1, "H15L-18 SafeSiteSub::GetSite SEH caught=%d", c);
        ows->lpVtbl->SetSite(ows, NULL);
        CHECK(site.refs == 1, "H15L-18 SafeSiteSub::GetSite leaked site ref: refs=%ld", (long)site.refs);

        /* Self-releasing site in SetSite -> UnwindHostPinM keeps HtmlDocumentObj alive */
        MockSiteUnk site_sr = { g_msu_vtbl, 1, 0, 0, (IUnknown *)ows };
        hr = ows->lpVtbl->SetSite(ows, (IUnknown *)&site_sr);
        CHECK(hr == S_OK && site_sr.release_target == NULL, "H15L-17 SafeSiteSub::SetSite SelfPin hr=%#lx", (unsigned long)hr);
        CHECK(site_sr.refs == 1, "H15L-17 SafeSiteSub destroyed cleanly: site_sr.refs=%ld", (long)site_sr.refs);
    }

    /* H15L-17 & H15L-18: HtmlDocumentObj OleObjectSub::Close SEH leak + SelfPin */
    IOleObject *oo = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&oo);
    CHECK(hr == S_OK && oo != NULL, "CoCreateInstance(HTMLDocument IOleObject) hr=%#lx", (unsigned long)hr);
    if (oo) {
        MockOleCont cont = { g_moc_vtbl, 1, 1, NULL };
        MockClientSite cs = { g_mcs_vtbl, 1, &cont };
        oo->lpVtbl->SetClientSite(oo, (IOleClientSite *)&cs);
        struct seh_node sn = {0};
        int c = seh_call(call_ole_close, oo, &sn);
        CHECK(c == 1, "H15L-18 OleObjectSub::Close SEH caught=%d", c);
        oo->lpVtbl->SetClientSite(oo, NULL);
        CHECK(cs.refs == 1 && cont.refs == 1, "H15L-18 OleObjectSub::Close leaked refs: cs=%ld cont=%ld",
              (long)cs.refs, (long)cont.refs);

        /* Self-releasing LockContainer in Close */
        cont.throw_on_lock = 0;
        cont.release_target = (IUnknown *)oo;
        oo->lpVtbl->SetClientSite(oo, (IOleClientSite *)&cs);
        hr = oo->lpVtbl->Close(oo, 0);
        CHECK(hr == S_OK && cont.release_target == NULL, "H15L-17 OleObjectSub::Close SelfPin hr=%#lx", (unsigned long)hr);
        CHECK(cs.refs == 1 && cont.refs == 1, "H15L-17 OleObjectSub::Close destroyed cleanly: cs=%ld cont=%ld",
              (long)cs.refs, (long)cont.refs);
    }

    /* H15L-17 & H15L-18: DwnBindInfoObj GetSite SEH leak + SetSite SelfPin */
    IOWS *dbi = NULL;
    hr = CoCreateInstance(&kCLSID_CDwnBindInfo, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite, (void **)&dbi);
    CHECK(hr == S_OK && dbi != NULL, "CoCreateInstance(CDwnBindInfo IOWS) hr=%#lx", (unsigned long)hr);
    if (dbi) {
        MockSiteUnk site = { g_msu_vtbl, 1, 1, 0, NULL };
        dbi->lpVtbl->SetSite(dbi, (IUnknown *)&site);
        struct seh_node sn = {0};
        int c = seh_call(call_getsite, dbi, &sn);
        CHECK(c == 1, "H15L-18 DwnBindInfo::GetSite SEH caught=%d", c);
        dbi->lpVtbl->SetSite(dbi, NULL);
        CHECK(site.refs == 1, "H15L-18 DwnBindInfo::GetSite leaked ref: refs=%ld", (long)site.refs);
        MockSiteUnk sr = { g_msu_vtbl, 1, 0, 0, (IUnknown *)dbi };
        hr = dbi->lpVtbl->SetSite(dbi, (IUnknown *)&sr);
        CHECK(hr == S_OK && sr.release_target == NULL && sr.refs == 1, "H15L-17 DwnBindInfo::SetSite SelfPin");
    }
}

/* ============================================================================
 * 3. H15L-19: script_extract_run_args SafeArrayAccessData UnwindUndo
 * ============================================================================ */
typedef struct MockDisp {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_addref;
    int throw_on_invoke;
    IUnknown *release_target;
} MockDisp;
static HRESULT WINAPI md_qi(void *i, REFIID r, void **p)
{
    MockDisp *m = (MockDisp *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&m->refs); *p = m; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(void *i)
{
    MockDisp *m = (MockDisp *)i;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_addref) { m->throw_on_addref = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI md_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockDisp *)i)->refs); }
static HRESULT WINAPI md_gtic(void *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI md_gti(void *i, UINT a, LCID b, ITypeInfo **t) { (void)i;(void)a;(void)b;*t=NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gid(void *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI md_inv(void *i, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    MockDisp *m = (MockDisp *)i; (void)id;(void)r;(void)l;(void)fl;(void)dp;(void)ei;(void)ae;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_invoke) { m->throw_on_invoke = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    if (res) { VariantInit(res); res->vt = VT_BSTR; res->bstrVal = SysAllocString(L"k"); }
    return S_OK;
}
static const void *const g_md_vtbl[7] = {
    (void *)md_qi, (void *)md_ar, (void *)md_rl, (void *)md_gtic, (void *)md_gti, (void *)md_gid, (void *)md_inv
};

typedef struct IScriptControl_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(void *, BSTR *);
    HRESULT (WINAPI *put_Language)(void *, BSTR);
    HRESULT (WINAPI *get_State)(void *, LONG *);
    HRESULT (WINAPI *put_State)(void *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(void *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(void *, LONG *);
    HRESULT (WINAPI *get_Timeout)(void *, LONG *);
    HRESULT (WINAPI *put_Timeout)(void *, LONG);
    HRESULT (WINAPI *get_AllowUI)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(void *, void **);
    HRESULT (WINAPI *get_Error)(void *, void **);
    HRESULT (WINAPI *get_CodeObject)(void *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(void *, void **);
    HRESULT (WINAPI *_AboutBox)(void *);
    HRESULT (WINAPI *AddObject)(void *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *AddCode)(void *, BSTR);
    HRESULT (WINAPI *Eval)(void *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(void *, BSTR);
    HRESULT (WINAPI *Run)(void *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptControl_Vtbl;
typedef struct IScriptControl_t { IScriptControl_Vtbl *lpVtbl; } IScriptControl_t;

struct RunArg { IScriptControl_t *sc; BSTR fn; SAFEARRAY *sa; };
static void call_sc_run(void *p)
{
    struct RunArg *a = (struct RunArg *)p;
    VARIANT res; VariantInit(&res);
    a->sc->lpVtbl->Run(a->sc, a->fn, &a->sa, &res);
}

static void test_h15l_19_safearray_lock(void)
{
#ifdef _WIN64
    return; /* msscript.ocx is 32-bit-only on Win11; tested on i386 */
#else
    IScriptControl_t *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(ScriptControl) hr=%#lx", (unsigned long)hr);
    if (!sc) return;

    BSTR lang = SysAllocString(L"JScript");
    BSTR code = SysAllocString(L"function f(x){ return 1; }");
    BSTR fn = SysAllocString(L"f");
    hr = sc->lpVtbl->put_Language(sc, lang);
    CHECK(hr == S_OK, "put_Language hr=%#lx", (unsigned long)hr);
    hr = sc->lpVtbl->AddCode(sc, code);
    CHECK(hr == S_OK, "AddCode hr=%#lx", (unsigned long)hr);

    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    CHECK(sa != NULL, "SafeArrayCreateVector");
    if (sa) {
        MockDisp md = { g_md_vtbl, 1, 0, 0, NULL };
        VARIANT *elem = NULL;
        SafeArrayAccessData(sa, (void **)&elem);
        VariantInit(&elem[0]);
        elem[0].vt = VT_DISPATCH;
        elem[0].pdispVal = (IDispatch *)&md;
        InterlockedIncrement(&md.refs);
        SafeArrayUnaccessData(sa);

        /* Arm SEH in AddRef during script_extract_run_args -> tt_VariantCopy */
        md.throw_on_addref = 1;
        struct RunArg ra = { sc, fn, sa };
        struct seh_node sn = {0};
        int c = seh_call(call_sc_run, &ra, &sn);
        CHECK(c == 1, "H15L-19 Run SEH caught=%d", c);

        /* Must NOT fail with DISP_E_ARRAYISLOCKED (0x8002000D) */
        hr = SafeArrayDestroy(sa);
        CHECK(hr == S_OK, "H15L-19 SafeArrayDestroy after SEH expected S_OK got %#lx", (unsigned long)hr);
        CHECK(md.refs == 1, "H15L-19 md refs=%ld", (long)md.refs);
    }

    SysFreeString(fn);
    SysFreeString(code);
    SysFreeString(lang);
    sc->lpVtbl->Release(sc);
#endif
}

/* ============================================================================
 * 4. H15L-12: SAX (SAXXMLReaderObj, SAXAttributesObj, MXWriterObj) SelfPin & SEH leaks
 * ============================================================================ */
typedef struct ISAXXMLReader_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getFeature)(void *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(void *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(void *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(void *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(void *, void **);
    HRESULT (WINAPI *putEntityResolver)(void *, void *);
    HRESULT (WINAPI *getContentHandler)(void *, void **);
    HRESULT (WINAPI *putContentHandler)(void *, void *);
    HRESULT (WINAPI *getDTDHandler)(void *, void **);
    HRESULT (WINAPI *putDTDHandler)(void *, void *);
    HRESULT (WINAPI *getErrorHandler)(void *, void **);
    HRESULT (WINAPI *putErrorHandler)(void *, void *);
    HRESULT (WINAPI *getBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *parse)(void *, VARIANT);
    HRESULT (WINAPI *parseURL)(void *, const WCHAR *);
} ISAXXMLReader_Vtbl;
typedef struct ISAXXMLReader_t { ISAXXMLReader_Vtbl *lpVtbl; } ISAXXMLReader_t;

typedef struct IMXAttributes_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(void *, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *addAttributeFromIndex)(void *, VARIANT, int);
    HRESULT (WINAPI *clear)(void *);
    HRESULT (WINAPI *removeAttribute)(void *, int);
    HRESULT (WINAPI *setAttribute)(void *, int, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *setAttributes)(void *, VARIANT);
} IMXAttributes_Vtbl;
typedef struct IMXAttributes_t { IMXAttributes_Vtbl *lpVtbl; } IMXAttributes_t;

typedef struct IMXWriter_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(void *, VARIANT);
    HRESULT (WINAPI *get_output)(void *, VARIANT *);
} IMXWriter_Vtbl;
typedef struct IMXWriter_t { IMXWriter_Vtbl *lpVtbl; } IMXWriter_t;

typedef struct ISAXContentHandler_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *putDocumentLocator)(void *, void *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(void *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (WINAPI *endElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(void *, const WCHAR *, int);
    HRESULT (WINAPI *ignorableWhitespace)(void *, const WCHAR *, int);
    HRESULT (WINAPI *processingInstruction)(void *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skippedEntity)(void *, const WCHAR *, int);
} ISAXContentHandler_Vtbl;
typedef struct ISAXContentHandler_t { ISAXContentHandler_Vtbl *lpVtbl; } ISAXContentHandler_t;

typedef struct MockSaxCH {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_start_elem;
    IUnknown *release_target;
} MockSaxCH;
static HRESULT WINAPI mch_qi(void *i, REFIID r, void **p)
{
    MockSaxCH *m = (MockSaxCH *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXContentHandler)) { InterlockedIncrement(&m->refs); *p = m; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mch_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockSaxCH *)i)->refs); }
static ULONG WINAPI mch_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockSaxCH *)i)->refs); }
static HRESULT WINAPI mch_loc(void *i, void *l) { (void)i;(void)l; return S_OK; }
static HRESULT WINAPI mch_sd(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI mch_ed(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI mch_spm(void *i, const WCHAR *a, int b, const WCHAR *c, int d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI mch_epm(void *i, const WCHAR *a, int b) { (void)i;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mch_se(void *i, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f, void *at)
{
    MockSaxCH *m = (MockSaxCH *)i; (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)at;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_start_elem) { m->throw_on_start_elem = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI mch_ee(void *i, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI mch_ch(void *i, const WCHAR *a, int b) { (void)i;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mch_pi(void *i, const WCHAR *a, int b, const WCHAR *c, int d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static const void *const g_mch_vtbl[14] = {
    (void *)mch_qi, (void *)mch_ar, (void *)mch_rl, (void *)mch_loc, (void *)mch_sd, (void *)mch_ed,
    (void *)mch_spm, (void *)mch_epm, (void *)mch_se, (void *)mch_ee, (void *)mch_ch, (void *)mch_ch,
    (void *)mch_pi, (void *)mch_ch
};

/* Mock ISAXAttributes (15 slots) */
typedef struct MockSaxAttrs {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_get_len;
    IUnknown *release_target;
} MockSaxAttrs;
static HRESULT WINAPI msa_qi(void *i, REFIID r, void **p)
{
    MockSaxAttrs *m = (MockSaxAttrs *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXAttributes)) { InterlockedIncrement(&m->refs); *p = m; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msa_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockSaxAttrs *)i)->refs); }
static ULONG WINAPI msa_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockSaxAttrs *)i)->refs); }
static HRESULT WINAPI msa_len(void *i, int *n)
{
    MockSaxAttrs *m = (MockSaxAttrs *)i;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_get_len) { m->throw_on_get_len = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    *n = 0; return S_OK;
}
static HRESULT WINAPI msa_stub(void *i) { (void)i; return E_NOTIMPL; }
static const void *const g_msa_vtbl[15] = {
    (void *)msa_qi, (void *)msa_ar, (void *)msa_rl, (void *)msa_len,
    (void *)msa_stub, (void *)msa_stub, (void *)msa_stub, (void *)msa_stub,
    (void *)msa_stub, (void *)msa_stub, (void *)msa_stub, (void *)msa_stub,
    (void *)msa_stub, (void *)msa_stub, (void *)msa_stub
};

/* Mock ISequentialStream */
typedef struct MockSeqStream {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_write;
    IUnknown *release_target;
} MockSeqStream;
static HRESULT WINAPI mss_qi(void *i, REFIID r, void **p)
{
    MockSeqStream *m = (MockSeqStream *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&m->refs); *p = m; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mss_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockSeqStream *)i)->refs); }
static ULONG WINAPI mss_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockSeqStream *)i)->refs); }
static HRESULT WINAPI mss_read(void *i, void *pv, ULONG cb, ULONG *pcb)
{ (void)i;(void)pv;(void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI mss_write(void *i, const void *pv, ULONG cb, ULONG *pcb)
{
    MockSeqStream *m = (MockSeqStream *)i; (void)pv;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_write) { m->throw_on_write = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    if (pcb) *pcb = cb;
    return S_OK;
}
static const void *const g_mss_vtbl[5] = {
    (void *)mss_qi, (void *)mss_ar, (void *)mss_rl, (void *)mss_read, (void *)mss_write
};

static void call_sax_parse(void *p)
{
    ISAXXMLReader_t *r = (ISAXXMLReader_t *)p;
    VARIANT v; VariantInit(&v);
    v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"<root><a/></root>");
    r->lpVtbl->parse(r, v);
    VariantClear(&v);
}
static void call_sax_set_attrs(void *p)
{
    void **a = (void **)p;
    IMXAttributes_t *ma = (IMXAttributes_t *)a[0];
    VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)a[1];
    ma->lpVtbl->setAttributes(ma, v);
}
static void call_mxw_end_doc(void *p)
{
    ISAXContentHandler_t *ch = (ISAXContentHandler_t *)p;
    ch->lpVtbl->endDocument(ch);
}

static void test_h15l_12_sax_mxwriter(void)
{
    /* 4a: SAXXMLReader60 SEH unwind in startElement -> no ch/LocGuard leak */
    ISAXXMLReader_t *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(hr == S_OK && rdr != NULL, "CoCreateInstance(SAXXMLReader60) hr=%#lx", (unsigned long)hr);
    if (rdr) {
        MockSaxCH ch = { g_mch_vtbl, 1, 1, NULL };
        rdr->lpVtbl->putContentHandler(rdr, &ch);
        struct seh_node sn = {0};
        int c = seh_call(call_sax_parse, rdr, &sn);
        CHECK(c == 1, "H15L-12 SAXXMLReader SEH caught=%d", c);
        rdr->lpVtbl->putContentHandler(rdr, NULL);
        rdr->lpVtbl->Release(rdr);
        CHECK(ch.refs == 1, "H15L-12 SAXXMLReader leaked content handler ref: refs=%ld", (long)ch.refs);
    }

    /* 4b: SAXXMLReader60 self-release in startElement -> SelfPin prevents UAF */
    rdr = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    if (rdr) {
        MockSaxCH ch2 = { g_mch_vtbl, 1, 0, (IUnknown *)rdr };
        rdr->lpVtbl->putContentHandler(rdr, &ch2);
        VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"<a/>");
        hr = rdr->lpVtbl->parse(rdr, v);
        VariantClear(&v);
        CHECK(hr == S_OK && ch2.release_target == NULL, "H15L-12 SAXXMLReader SelfPin hr=%#lx", (unsigned long)hr);
        CHECK(ch2.refs == 1, "H15L-12 SAXXMLReader destroyed cleanly: ch2.refs=%ld", (long)ch2.refs);
    }

    /* 4c: SAXAttributes60 SEH unwind + SelfPin */
    IMXAttributes_t *ma = NULL;
    hr = CoCreateInstance(&kCLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXAttributes, (void **)&ma);
    CHECK(hr == S_OK && ma != NULL, "CoCreateInstance(SAXAttributes60) hr=%#lx", (unsigned long)hr);
    if (ma) {
        MockSaxAttrs sa = { g_msa_vtbl, 1, 1, NULL };
        void *args[2] = { ma, &sa };
        struct seh_node sn = {0};
        int c = seh_call(call_sax_set_attrs, args, &sn);
        CHECK(c == 1, "H15L-12 SAXAttributes SEH caught=%d", c);
        CHECK(sa.refs == 1, "H15L-12 SAXAttributes leaked sa ref: refs=%ld", (long)sa.refs);

        sa.throw_on_get_len = 0;
        sa.release_target = (IUnknown *)ma;
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&sa;
        hr = ma->lpVtbl->setAttributes(ma, v);
        CHECK(hr == S_OK && sa.release_target == NULL && sa.refs == 1, "H15L-12 SAXAttributes SelfPin");
    }

    /* 4d: MXXMLWriter60 SEH unwind in flush_internal + SelfPin in on_start_elem */
    IMXWriter_t *wr = NULL;
    hr = CoCreateInstance(&kCLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&wr);
    CHECK(hr == S_OK && wr != NULL, "CoCreateInstance(MXXMLWriter60) hr=%#lx", (unsigned long)hr);
    if (wr) {
        ISAXContentHandler_t *wch = NULL;
        hr = wr->lpVtbl->QueryInterface(wr, &kIID_ISAXContentHandler, (void **)&wch);
        CHECK(hr == S_OK && wch != NULL, "MXXMLWriter60 QI ISAXContentHandler hr=%#lx", (unsigned long)hr);
        if (wch) {
            MockSeqStream stm = { g_mss_vtbl, 1, 0, NULL };
            VARIANT vo; VariantInit(&vo); vo.vt = VT_UNKNOWN; vo.punkVal = (IUnknown *)&stm;
            wr->lpVtbl->put_output(wr, vo);
            wch->lpVtbl->startDocument(wch);
            stm.throw_on_write = 1;
            struct seh_node sn = {0};
            int c = seh_call(call_mxw_end_doc, wch, &sn);
            CHECK(c == 1, "H15L-12 MXWriter flush SEH caught=%d", c);
            VARIANT ve; VariantInit(&ve);
            wr->lpVtbl->put_output(wr, ve);
            CHECK(stm.refs == 1, "H15L-12 MXWriter leaked stream ref after flush SEH: refs=%ld", (long)stm.refs);

            /* SelfPin in on_start_elem */
            wr->lpVtbl->Release(wr); /* wch holds the sole remaining ref */
            MockSaxAttrs sa2 = { g_msa_vtbl, 1, 0, (IUnknown *)wch };
            hr = wch->lpVtbl->startElement(wch, L"", 0, L"x", 1, L"x", 1, &sa2);
            CHECK(hr == S_OK && sa2.release_target == NULL, "H15L-12 MXWriter on_start_elem SelfPin hr=%#lx", (unsigned long)hr);
        } else {
            wr->lpVtbl->Release(wr);
        }
    }
}

/* ============================================================================
 * 5. H15L-20: ActiveScript / ScriptControl / Dictionary / XMLParser / HHCtrl / MsitMoniker
 * ============================================================================ */
typedef struct MockScriptSite {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_lcid;
    IUnknown *release_target;
} MockScriptSite;
static HRESULT WINAPI msite_qi(void *i, REFIID r, void **p)
{
    MockScriptSite *m = (MockScriptSite *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite)) { InterlockedIncrement(&m->refs); *p = m; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msite_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockScriptSite *)i)->refs); }
static ULONG WINAPI msite_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockScriptSite *)i)->refs); }
static HRESULT WINAPI msite_lcid(void *i, LCID *l)
{
    MockScriptSite *m = (MockScriptSite *)i;
    if (m->release_target) { IUnknown *t = m->release_target; m->release_target = NULL; t->lpVtbl->Release(t); }
    if (m->throw_on_lcid) { m->throw_on_lcid = 0; RaiseException(H15_EXC, 0, 0, NULL); }
    *l = 0x0409; return S_OK;
}
static HRESULT WINAPI msite_stub(void *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI msite_ok(void *i) { (void)i; return S_OK; }
static const void *const g_msite_vtbl[11] = {
    (void *)msite_qi, (void *)msite_ar, (void *)msite_rl, (void *)msite_lcid,
    (void *)msite_stub, (void *)msite_stub, (void *)msite_ok, (void *)msite_ok,
    (void *)msite_ok, (void *)msite_ok, (void *)msite_ok
};

typedef struct IDictionary_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(void *, VARIANT *, VARIANT *);
} IDictionary_Vtbl;
typedef struct IDictionary_t { IDictionary_Vtbl *lpVtbl; } IDictionary_t;

typedef struct IXMLParser_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetFactory)(void *, IUnknown *);
    HRESULT (WINAPI *GetFactory)(void *, IUnknown **);
} IXMLParser_Vtbl;
typedef struct IXMLParser_t { IXMLParser_Vtbl *lpVtbl; } IXMLParser_t;

static void call_as_setsite(void *p)
{
    void **a = (void **)p;
    IActiveScript *as = (IActiveScript *)a[0];
    as->lpVtbl->SetScriptSite(as, (IActiveScriptSite *)a[1]);
}
static void call_oo_getcs(void *p)
{
    IOleObject *oo = (IOleObject *)p;
    IOleClientSite *out = NULL;
    oo->lpVtbl->GetClientSite(oo, &out);
}
static void call_cp_advise(void *p)
{
    void **a = (void **)p;
    IConnectionPoint *cp = (IConnectionPoint *)a[0];
    DWORD ck = 0;
    cp->lpVtbl->Advise(cp, (IUnknown *)a[1], &ck);
}
static void call_dict_put(void *p)
{
    void **a = (void **)p;
    IDictionary_t *d = (IDictionary_t *)a[0];
    d->lpVtbl->put_Item(d, (VARIANT *)a[1], (VARIANT *)a[2]);
}
static void call_xp_getfac(void *p)
{
    IXMLParser_t *xp = (IXMLParser_t *)p;
    IUnknown *f = NULL;
    xp->lpVtbl->GetFactory(xp, &f);
}

struct MsitRaceArg {
    IMoniker *mk;
    volatile LONG stop;
};
static DWORD WINAPI msit_reader_thread(void *p)
{
    struct MsitRaceArg *a = (struct MsitRaceArg *)p;
    for (int i = 0; i < 400 && !a->stop; i++) {
        LPOLESTR dn = NULL;
        if (SUCCEEDED(a->mk->lpVtbl->GetDisplayName(a->mk, NULL, NULL, &dn)) && dn)
            CoTaskMemFree(dn);
    }
    return 0;
}

static void test_h15l_20_script_classes(void)
{
    /* 5a: ActiveScriptEngineObj::SetScriptSite SEH leak + SelfPin */
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(JScript) hr=%#lx", (unsigned long)hr);
    if (as) {
        MockScriptSite site = { g_msite_vtbl, 1, 1, NULL };
        void *args[2] = { as, &site };
        struct seh_node sn = {0};
        int c = seh_call(call_as_setsite, args, &sn);
        CHECK(c == 1, "H15L-20 ActiveScript SetScriptSite SEH caught=%d", c);
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
        CHECK(site.refs == 1, "H15L-20 ActiveScript SetScriptSite leaked site ref: refs=%ld", (long)site.refs);
    }
    as = NULL;
    hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    if (as) {
        MockScriptSite site2 = { g_msite_vtbl, 1, 0, (IUnknown *)as };
        hr = as->lpVtbl->SetScriptSite(as, (IActiveScriptSite *)&site2);
        CHECK(hr == S_OK && site2.release_target == NULL, "H15L-20 ActiveScript SetScriptSite SelfPin hr=%#lx", (unsigned long)hr);
        CHECK(site2.refs == 1, "H15L-20 ActiveScript destroyed cleanly: site2.refs=%ld", (long)site2.refs);
    }

    /* 5b: ScriptControl OleObjTearOff::GetClientSite + ScriptConnPointObj::Advise SEH leaks */
#ifndef _WIN64
    IOleObject *sc_oo = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&sc_oo);
    CHECK(hr == S_OK && sc_oo != NULL, "CoCreateInstance(ScriptControl IOleObject) hr=%#lx", (unsigned long)hr);
    if (sc_oo) {
        MockSiteUnk cs = { g_msu_vtbl, 1, 0, 0, NULL };
        sc_oo->lpVtbl->SetClientSite(sc_oo, (IOleClientSite *)&cs);
        cs.throw_on_addref = 1;
        struct seh_node sn = {0};
        int c = seh_call(call_oo_getcs, sc_oo, &sn);
        CHECK(c == 1, "H15L-20 ScriptControl GetClientSite SEH caught=%d", c);
        sc_oo->lpVtbl->SetClientSite(sc_oo, NULL);
        CHECK(cs.refs == 1, "H15L-20 ScriptControl GetClientSite leaked GuestRef: refs=%ld", (long)cs.refs);

        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(sc_oo->lpVtbl->QueryInterface(sc_oo, &kIID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            IConnectionPoint *cp = NULL;
            if (SUCCEEDED(cpc->lpVtbl->FindConnectionPoint(cpc, &kIID_IPropertyNotifySink, &cp)) && cp) {
                MockSiteUnk sink = { g_msu_vtbl, 1, 0, 1, NULL };
                void *args[2] = { cp, &sink };
                struct seh_node sn2 = {0};
                int c2 = seh_call(call_cp_advise, args, &sn2);
                CHECK(c2 == 1, "H15L-20 ScriptConnPointObj::Advise SEH caught=%d", c2);
                ULONG rem = cp->lpVtbl->Release(cp);
                CHECK(rem == 0, "H15L-20 ScriptConnPointObj::Advise leaked self pin: rem=%lu", (unsigned long)rem);
            }
            cpc->lpVtbl->Release(cpc);
        }
        sc_oo->lpVtbl->Release(sc_oo);
    }

    /* 5b2: ScriptControlObj::Invoke SelfPin when arg DISPID_VALUE releases last ref to ScriptControl */
    IDispatch *sc_disp = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sc_disp);
    CHECK(hr == S_OK && sc_disp != NULL, "CoCreateInstance(ScriptControl IDispatch) hr=%#lx", (unsigned long)hr);
    if (sc_disp) {
        MockDisp sr_arg = { g_md_vtbl, 1, 0, 0, (IUnknown *)sc_disp };
        VARIANT varg; VariantInit(&varg); varg.vt = VT_DISPATCH; varg.pdispVal = (IDispatch *)&sr_arg;
        DISPPARAMS dp = { &varg, NULL, 1, 0 };
        /* DISPID 0x7d0 = AddCode; get_arg0_u16 -> variant_to_u16 invokes sr_arg DISPID_VALUE which releases sc_disp */
        hr = sc_disp->lpVtbl->Invoke(sc_disp, 0x7d0, &kIID_NULL, 0x0409, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        CHECK(sr_arg.release_target == NULL && sr_arg.refs == 1,
              "H15L-20 ScriptControl::Invoke SelfPin hr=%#lx refs=%ld", (unsigned long)hr, (long)sr_arg.refs);
    }
#endif

    /* 5c: DictionaryObj::put_Item SEH leak of key VarBox + SelfPin */
    IDictionary_t *dict = NULL;
    hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, (void **)&dict);
    CHECK(hr == S_OK && dict != NULL, "CoCreateInstance(Dictionary) hr=%#lx", (unsigned long)hr);
    if (dict) {
        MockDisp key_d = { g_md_vtbl, 1, 0, 0, NULL };
        MockDisp val_d = { g_md_vtbl, 1, 1, 0, NULL };
        VARIANT vk, vv;
        VariantInit(&vk); vk.vt = VT_DISPATCH; vk.pdispVal = (IDispatch *)&key_d;
        VariantInit(&vv); vv.vt = VT_DISPATCH; vv.pdispVal = (IDispatch *)&val_d;
        void *args[3] = { dict, &vk, &vv };
        struct seh_node sn = {0};
        int c = seh_call(call_dict_put, args, &sn);
        CHECK(c == 1, "H15L-20 Dictionary put_Item SEH caught=%d", c);
        CHECK(key_d.refs == 1, "H15L-20 Dictionary put_Item leaked key ref: refs=%ld", (long)key_d.refs);

        /* SelfPin when key's DISPID_VALUE releases last ref to dict */
        MockDisp sr_k = { g_md_vtbl, 1, 0, 0, (IUnknown *)dict };
        VARIANT vk2, vv2;
        VariantInit(&vk2); vk2.vt = VT_DISPATCH; vk2.pdispVal = (IDispatch *)&sr_k;
        VariantInit(&vv2); vv2.vt = VT_I4; vv2.lVal = 42;
        hr = dict->lpVtbl->put_Item(dict, &vk2, &vv2);
        CHECK(hr == S_OK && sr_k.release_target == NULL, "H15L-20 Dictionary put_Item SelfPin hr=%#lx", (unsigned long)hr);
        CHECK(sr_k.refs == 1, "H15L-20 Dictionary destroyed cleanly: sr_k.refs=%ld", (long)sr_k.refs);
    }

    /* 5d: XMLParser30::GetFactory + HHCtrl::GetClientSite SEH leaks */
    IXMLParser_t *xp = NULL;
    hr = CoCreateInstance(&kCLSID_XMLParser30, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLParser, (void **)&xp);
    CHECK(hr == S_OK && xp != NULL, "CoCreateInstance(XMLParser30) hr=%#lx", (unsigned long)hr);
    if (xp) {
        MockSiteUnk fac = { g_msu_vtbl, 1, 0, 0, NULL };
        xp->lpVtbl->SetFactory(xp, (IUnknown *)&fac);
        fac.throw_on_addref = 1;
        struct seh_node sn = {0};
        int c = seh_call(call_xp_getfac, xp, &sn);
        CHECK(c == 1, "H15L-20 XMLParser GetFactory SEH caught=%d", c);
        xp->lpVtbl->SetFactory(xp, NULL);
        CHECK(fac.refs == 1, "H15L-20 XMLParser GetFactory leaked ref: refs=%ld", (long)fac.refs);
        xp->lpVtbl->Release(xp);
    }

    IOleObject *hh_oo = NULL;
    hr = CoCreateInstance(&kCLSID_HHCtrl, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&hh_oo);
    CHECK(hr == S_OK && hh_oo != NULL, "CoCreateInstance(HHCtrl IOleObject) hr=%#lx", (unsigned long)hr);
    if (hh_oo) {
        MockSiteUnk hcs = { g_msu_vtbl, 1, 0, 0, NULL };
        hh_oo->lpVtbl->SetClientSite(hh_oo, (IOleClientSite *)&hcs);
        hcs.throw_on_addref = 1;
        struct seh_node sn = {0};
        int c = seh_call(call_oo_getcs, hh_oo, &sn);
        CHECK(c == 1, "H15L-20 HHCtrl GetClientSite SEH caught=%d", c);
        hh_oo->lpVtbl->SetClientSite(hh_oo, NULL);
        CHECK(hcs.refs == 1, "H15L-20 HHCtrl GetClientSite leaked SiteBox ref: refs=%ld", (long)hcs.refs);
        hh_oo->lpVtbl->Release(hh_oo);
    }

    /* 5e: MsitMonikerObj Save SelfPin + concurrent Load/GetDisplayName */
    IParseDisplayName *pdn = NULL;
    IMoniker *mk = NULL;
    hr = CoCreateInstance(&kCLSID_MSITStore, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(hr == S_OK && pdn != NULL, "CoCreateInstance(MSITStore IParseDisplayName) hr=%#lx", (unsigned long)hr);
    if (pdn) {
        ULONG eaten = 0;
        WCHAR init_url[] = L"@msitstore:c:\\a.chm::/idx.htm";
        hr = pdn->lpVtbl->ParseDisplayName(pdn, NULL, init_url, &eaten, &mk);
        CHECK(hr == S_OK && mk != NULL, "MSITStore ParseDisplayName hr=%#lx", (unsigned long)hr);
        pdn->lpVtbl->Release(pdn);
    }
    if (mk) {
        struct MsitRaceArg rarg = { mk, 0 };
        HANDLE th = CreateThread(NULL, 0, msit_reader_thread, &rarg, 0, NULL);
        IStream *mem = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &mem)) && mem) {
            static const WCHAR kUrl[] = L"ms-its:c:\\a.chm::/idx.htm";
            ULONG chars = (ULONG)(sizeof(kUrl) / sizeof(WCHAR) - 1);
            for (int i = 0; i < 100; i++) {
                LARGE_INTEGER z = {0};
                mem->lpVtbl->Seek(mem, z, STREAM_SEEK_SET, NULL);
                ULONG wr = 0;
                mem->lpVtbl->Write(mem, &chars, sizeof(chars), &wr);
                mem->lpVtbl->Write(mem, kUrl, chars * 2, &wr);
                mem->lpVtbl->Seek(mem, z, STREAM_SEEK_SET, NULL);
                mk->lpVtbl->Load(mk, mem);
            }
            mem->lpVtbl->Release(mem);
        }
        InterlockedExchange(&rarg.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

        /* Save SelfPin */
        MockSeqStream stm = { g_mss_vtbl, 1, 0, (IUnknown *)mk };
        hr = mk->lpVtbl->Save(mk, (IStream *)&stm, FALSE);
        CHECK(hr == S_OK && stm.release_target == NULL, "H15L-20 MsitMoniker::Save SelfPin hr=%#lx", (unsigned long)hr);
    }
}

/* ============================================================================
 * 6. H15L-32: FileTextStreamObj & ProtocolObj TryBuf sanity
 * ============================================================================ */
static void test_h15l_32_textstream_and_proto(void)
{
    WCHAR tdir[MAX_PATH] = {0}, tfile[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h15", 0, tfile);
    HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *txt = "line1\r\nline2\r\nhello world";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
        CloseHandle(hf);
    }

    IDispatch *fso = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
    CHECK(hr == S_OK && fso != NULL, "CoCreateInstance(FSO) hr=%#lx", (unsigned long)hr);
    if (fso) {
        LPOLESTR nm = (LPOLESTR)L"OpenTextFile";
        DISPID id = -1;
        hr = fso->lpVtbl->GetIDsOfNames(fso, &kIID_NULL, &nm, 1, 0, &id);
        CHECK(hr == S_OK, "FSO GetIDsOfNames(OpenTextFile) hr=%#lx", (unsigned long)hr);
        VARIANT args[2];
        VariantInit(&args[0]); args[0].vt = VT_I4; args[0].lVal = 1; /* ForReading */
        VariantInit(&args[1]); args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(tfile);
        DISPPARAMS dp = { args, NULL, 2, 0 };
        VARIANT vts; VariantInit(&vts);
        hr = fso->lpVtbl->Invoke(fso, id, &kIID_NULL, 0, DISPATCH_METHOD, &dp, &vts, NULL, NULL);
        VariantClear(&args[1]);
        CHECK(hr == S_OK && vts.vt == VT_DISPATCH && vts.pdispVal != NULL, "OpenTextFile hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && vts.vt == VT_DISPATCH && vts.pdispVal) {
            IDispatch *ts = vts.pdispVal;
            LPOLESTR rl = (LPOLESTR)L"ReadLine", rd = (LPOLESTR)L"Read", cl = (LPOLESTR)L"Close";
            DISPID id_rl = -1, id_rd = -1, id_cl = -1;
            ts->lpVtbl->GetIDsOfNames(ts, &kIID_NULL, &rl, 1, 0, &id_rl);
            ts->lpVtbl->GetIDsOfNames(ts, &kIID_NULL, &rd, 1, 0, &id_rd);
            ts->lpVtbl->GetIDsOfNames(ts, &kIID_NULL, &cl, 1, 0, &id_cl);
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT r1; VariantInit(&r1);
            hr = ts->lpVtbl->Invoke(ts, id_rl, &kIID_NULL, 0, DISPATCH_METHOD, &dp0, &r1, NULL, NULL);
            CHECK(hr == S_OK && r1.vt == VT_BSTR && wcscmp(r1.bstrVal, L"line1") == 0, "TextStream ReadLine");
            VariantClear(&r1);

            /* Read(0x7FFFFFFF) on small file must NOT over-allocate 2 GiB */
            VARIANT a1; VariantInit(&a1); a1.vt = VT_I4; a1.lVal = 0x7FFFFFFF;
            DISPPARAMS dp1 = { &a1, NULL, 1, 0 };
            VARIANT r2; VariantInit(&r2);
            hr = ts->lpVtbl->Invoke(ts, id_rd, &kIID_NULL, 0, DISPATCH_METHOD, &dp1, &r2, NULL, NULL);
            CHECK(SUCCEEDED(hr) && r2.vt == VT_BSTR && wcscmp(r2.bstrVal, L"line2\r\nhello world") == 0,
                  "H15L-32 TextStream Read(INT_MAX) hr=%#lx", (unsigned long)hr);
            VariantClear(&r2);
            ts->lpVtbl->Invoke(ts, id_cl, &kIID_NULL, 0, DISPATCH_METHOD, &dp0, NULL, NULL, NULL);
            ts->lpVtbl->Release(ts);
        }
        fso->lpVtbl->Release(fso);
    }

    /* ProtocolObj FileProtocol Start + Read round-trip */
    IInternetProtocol *fp = NULL;
    hr = CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&fp);
    CHECK(hr == S_OK && fp != NULL, "CoCreateInstance(FileProtocol) hr=%#lx", (unsigned long)hr);
    if (fp) {
        WCHAR url[MAX_PATH + 16];
        wcscpy(url, L"file:///");
        wcscat(url, tfile);
        for (WCHAR *p = url; *p; p++) if (*p == L'\\') *p = L'/';
        hr = fp->lpVtbl->Start(fp, url, NULL, NULL, 0, 0);
        CHECK(hr == S_OK, "H15L-32 FileProtocol Start hr=%#lx", (unsigned long)hr);
        char buf[64] = {0};
        ULONG got = 0;
        hr = fp->lpVtbl->Read(fp, buf, sizeof(buf) - 1, &got);
        CHECK(SUCCEEDED(hr) && got == 25 && memcmp(buf, "line1\r\nline2\r\nhello world", 25) == 0,
              "H15L-32 FileProtocol Read hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
        fp->lpVtbl->Release(fp);
    }

    DeleteFileW(tfile);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_h15l_1_monprotsink();
    test_h15l_10_17_18_mshtml_classes();
    test_h15l_19_safearray_lock();
    test_h15l_12_sax_mxwriter();
    test_h15l_20_script_classes();
    test_h15l_32_textstream_and_proto();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H15L_SCR_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H15L_SCR_1440 OK\n");
    return 0;
}
