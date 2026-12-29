/*
 * Bug Hunt 34 + 35 P1/P2 regression test (test_h35_p1_web_u32misc_1440), dual-arch:
 *   1. src/p2_web_mshtml_classes.cpp (H35-AV-06): OleObject::Close SEH unwind from
 *      IOleClientSite::QueryInterface / GetContainer / IOleContainer::LockContainer
 *      verifies zero leaked std::shared_ptr / COM refcounts on client_site & container.
 *   2. src/p2_web_mshtml_classes.cpp (H35-UNIFY-04): read_wstr & read_written via
 *      tt_peek_guest_wstr (long >8192-char strings + PAGE_NOACCESS fault safety).
 *   3. src/p2_web_mshtml_classes.cpp (H34-DLK-07): HttpProtocol async Start + Abort /
 *      Terminate lifecycle & SEH unwind from IInternetBindInfo::GetBindInfo.
 *   4. src/user32_misc.cpp (H34-CONT-03): 32-stripe sharded prop_lock / prop_indices /
 *      prop_deferred_atoms across 64 windows (>8 props/window, overwrites, EnumPropsExW,
 *      RemovePropW, concurrent multi-thread readers/writers, DestroyWindow cleanup).
 *   5. src/user32_misc.cpp (H35-SC-06): adjacency-list attach_adj + visited hash set
 *      above 64-entry SBO in attached_queue_bfs_locked (80-thread connected component,
 *      cycles, duplicate edge refcounts, partial detach, thread-exit cleanup).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0003506u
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

/* ================================================================== 1 & 2. H35-AV-06 + H35-UNIFY-04 */

static const GUID kCLSID_HTMLDocument  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IOleObject      = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite  = { 0x00000118, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleContainer   = { 0x0000011B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IHTMLDocument2  = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };

typedef struct FakeContainer {
    const IOleContainerVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_lock;
} FakeContainer;

static HRESULT WINAPI fc_qi(IOleContainer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IOleContainer)) {
        *ppv = self;
        InterlockedIncrement(&((FakeContainer *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fc_addref(IOleContainer *self) { return (ULONG)InterlockedIncrement(&((FakeContainer *)self)->refs); }
static ULONG WINAPI fc_release(IOleContainer *self) { return (ULONG)InterlockedDecrement(&((FakeContainer *)self)->refs); }
static HRESULT WINAPI fc_parse(IOleContainer *s, IBindCtx *b, LPOLESTR d, ULONG *e, IMoniker **m) { (void)s; (void)b; (void)d; (void)e; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fc_enum(IOleContainer *s, DWORD f, IEnumUnknown **e) { (void)s; (void)f; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI fc_lock(IOleContainer *self, BOOL fLock)
{
    (void)fLock;
    if (((FakeContainer *)self)->throw_on_lock) raise_it();
    return S_OK;
}
static const IOleContainerVtbl kFcVtbl = { fc_qi, fc_addref, fc_release, fc_parse, fc_enum, fc_lock };

typedef struct FakeClientSite {
    const IOleClientSiteVtbl *lpVtbl;
    volatile LONG refs;
    int throw_mode; /* 1=QI, 2=GetContainer, 3=Container::LockContainer */
    FakeContainer *cont;
} FakeClientSite;

static HRESULT WINAPI fcs_qi(IOleClientSite *self, REFIID riid, void **ppv)
{
    FakeClientSite *f = (FakeClientSite *)self;
    if (!ppv) return E_POINTER;
    if (f->throw_mode == 1 && IsEqualGUID(riid, &kIID_IOleClientSite)) raise_it();
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IOleClientSite)) {
        *ppv = self;
        InterlockedIncrement(&f->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fcs_addref(IOleClientSite *self) { return (ULONG)InterlockedIncrement(&((FakeClientSite *)self)->refs); }
static ULONG WINAPI fcs_release(IOleClientSite *self) { return (ULONG)InterlockedDecrement(&((FakeClientSite *)self)->refs); }
static HRESULT WINAPI fcs_save(IOleClientSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI fcs_mon(IOleClientSite *s, DWORD a, DWORD b, IMoniker **m) { (void)s; (void)a; (void)b; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fcs_getcont(IOleClientSite *self, IOleContainer **pp)
{
    FakeClientSite *f = (FakeClientSite *)self;
    if (!pp) return E_POINTER;
    if (f->throw_mode == 2) raise_it();
    f->cont->throw_on_lock = (f->throw_mode == 3);
    InterlockedIncrement(&f->cont->refs);
    *pp = (IOleContainer *)f->cont;
    return S_OK;
}
static HRESULT WINAPI fcs_show(IOleClientSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI fcs_onshow(IOleClientSite *s, BOOL b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI fcs_req(IOleClientSite *s) { (void)s; return S_OK; }
static const IOleClientSiteVtbl kFcsVtbl = {
    fcs_qi, fcs_addref, fcs_release, fcs_save, fcs_mon, fcs_getcont, fcs_show, fcs_onshow, fcs_req
};

static void call_ole_close(void *arg)
{
    IOleObject *ole = (IOleObject *)arg;
    ole->lpVtbl->Close(ole, OLECLOSE_NOSAVE);
}

static void test_mshtml_close_and_wstr(void)
{
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole != NULL, "CoCreateInstance HTMLDocument failed: 0x%08lx", (unsigned long)hr);
    if (!ole) return;

    /* H35-AV-06: SEH unwind from QI, GetContainer, and LockContainer during OleObject::Close */
    FakeContainer cont = { &kFcVtbl, 1, 0 };
    FakeClientSite site = { &kFcsVtbl, 1, 0, &cont };

    hr = ole->lpVtbl->SetClientSite(ole, (IOleClientSite *)&site);
    CHECK(SUCCEEDED(hr), "SetClientSite failed: 0x%08lx", (unsigned long)hr);
    CHECK(site.refs == 2, "SetClientSite refcount=%ld expected 2", (long)site.refs);

    for (int mode = 1; mode <= 3; mode++) {
        site.throw_mode = mode;
        CHECK(unwinds(call_ole_close, ole), "OleObject::Close mode=%d did not unwind as expected", mode);
        CHECK(site.refs == 2, "after Close unwind mode=%d site.refs=%ld expected 2 (leaked shared_ptr/COM ref)", mode, (long)site.refs);
        CHECK(cont.refs == 1, "after Close unwind mode=%d cont.refs=%ld expected 1 (leaked container ref)", mode, (long)cont.refs);
    }

    site.throw_mode = 0;
    hr = ole->lpVtbl->SetClientSite(ole, NULL);
    CHECK(SUCCEEDED(hr), "SetClientSite(NULL) failed: 0x%08lx", (unsigned long)hr);
    CHECK(site.refs == 1, "after SetClientSite(NULL) site.refs=%ld expected 1", (long)site.refs);
    CHECK(cont.refs == 1, "after SetClientSite(NULL) cont.refs=%ld expected 1", (long)cont.refs);

    /* H35-UNIFY-04: read_wstr via tt_peek_guest_wstr (long >8192-char string + PAGE_NOACCESS fault safety) */
    WCHAR *long_app = (WCHAR *)malloc(10002 * sizeof(WCHAR));
    CHECK(long_app != NULL, "malloc long_app");
    if (long_app) {
        for (int i = 0; i < 10000; i++) long_app[i] = (WCHAR)('A' + (i % 26));
        long_app[10000] = 0;
        hr = ole->lpVtbl->SetHostNames(ole, long_app, L"Obj1440");
        CHECK(SUCCEEDED(hr), "SetHostNames 10000-char failed: 0x%08lx", (unsigned long)hr);
        free(long_app);
    }

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        hr = ole->lpVtbl->SetHostNames(ole, (LPCWSTR)noacc, L"Obj");
        CHECK(hr == E_INVALIDARG, "SetHostNames(PAGE_NOACCESS) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
        hr = ole->lpVtbl->SetHostNames(ole, L"App", (LPCWSTR)noacc);
        CHECK(hr == E_INVALIDARG, "SetHostNames(obj=PAGE_NOACCESS) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
    }

    /* H35-UNIFY-04 sibling: read_written via IDispatch::Invoke("write") with long string & faulting BSTR */
    IDispatch *disp = NULL;
    hr = ole->lpVtbl->QueryInterface(ole, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "QI IDispatch on HTMLDocument failed: 0x%08lx", (unsigned long)hr);
    if (disp) {
        LPOLESTR wname = (LPOLESTR)L"write";
        DISPID did = DISPID_UNKNOWN;
        hr = disp->lpVtbl->GetIDsOfNames(disp, &IID_NULL, &wname, 1, LOCALE_USER_DEFAULT, &did);
        CHECK(SUCCEEDED(hr), "GetIDsOfNames(write) failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            /* Long >8192-char HTML string */
            size_t n = 9000;
            WCHAR *html = (WCHAR *)malloc((n + 32) * sizeof(WCHAR));
            if (html) {
                memcpy(html, L"<p>", 3 * sizeof(WCHAR));
                for (size_t i = 0; i < n; i++) html[3 + i] = L'x';
                memcpy(html + 3 + n, L"</p>", 5 * sizeof(WCHAR));
                BSTR b = SysAllocString(html);
                VARIANT arg;
                VariantInit(&arg);
                arg.vt = VT_BSTR;
                arg.bstrVal = b;
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                hr = disp->lpVtbl->Invoke(disp, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                CHECK(SUCCEEDED(hr), "document.write(9000-char) failed: 0x%08lx", (unsigned long)hr);
                SysFreeString(b);
                free(html);
            }
            /* Faulting BSTR pointer (no host SIGSEGV) */
            if (noacc) {
                VARIANT arg;
                VariantInit(&arg);
                arg.vt = VT_BSTR;
                arg.bstrVal = (BSTR)noacc;
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                (void)disp->lpVtbl->Invoke(disp, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            }
        }
        disp->lpVtbl->Release(disp);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    ole->lpVtbl->Release(ole);
}

/* ================================================================== 3. H34-DLK-07: HttpProtocol Start/Abort */

static const GUID kCLSID_HttpProtocol    = { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocol = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

typedef struct IProtVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Start)(void *, LPCWSTR, void *, void *, DWORD, HANDLE_PTR);
    HRESULT (WINAPI *Continue)(void *, void *);
    HRESULT (WINAPI *Abort)(void *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(void *, DWORD);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *LockRequest)(void *, DWORD);
    HRESULT (WINAPI *UnlockRequest)(void *);
} IProtVtbl;
typedef struct IProt { const IProtVtbl *lpVtbl; } IProt;

typedef struct ISinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Switch)(void *, void *);
    HRESULT (WINAPI *ReportProgress)(void *, ULONG, LPCWSTR);
    HRESULT (WINAPI *ReportData)(void *, DWORD, ULONG, ULONG);
    HRESULT (WINAPI *ReportResult)(void *, HRESULT, DWORD, LPCWSTR);
} ISinkVtbl;

typedef struct FakeSink {
    const ISinkVtbl *lpVtbl;
    volatile LONG refs;
} FakeSink;

static HRESULT WINAPI fs_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((FakeSink *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeSink *)self)->refs); }
static ULONG WINAPI fs_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeSink *)self)->refs); }
static HRESULT WINAPI fs_switch(void *s, void *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI fs_prog(void *s, ULONG a, LPCWSTR b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI fs_data(void *s, DWORD a, ULONG b, ULONG c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI fs_res(void *s, HRESULT a, DWORD b, LPCWSTR c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static const ISinkVtbl kFsVtbl = { fs_qi, fs_addref, fs_release, fs_switch, fs_prog, fs_data, fs_res };

typedef struct IBindInfoVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBindInfo)(void *, DWORD *, void *);
    HRESULT (WINAPI *GetBindString)(void *, ULONG, LPOLESTR *, ULONG, ULONG *);
} IBindInfoVtbl_;

typedef struct FakeBindInfo {
    const IBindInfoVtbl_ *lpVtbl;
    volatile LONG refs;
    int throw_on_get;
} FakeBindInfo;

static HRESULT WINAPI fbi_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((FakeBindInfo *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fbi_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeBindInfo *)self)->refs); }
static ULONG WINAPI fbi_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeBindInfo *)self)->refs); }
static HRESULT WINAPI fbi_get(void *self, DWORD *grf, void *bi)
{
    FakeBindInfo *f = (FakeBindInfo *)self;
    if (f->throw_on_get) raise_it();
    if (grf) *grf = 0x1u; /* BINDF_ASYNCHRONOUS */
    (void)bi;
    return S_OK;
}
static HRESULT WINAPI fbi_str(void *s, ULONG a, LPOLESTR *b, ULONG c, ULONG *d) { (void)s; (void)a; (void)b; (void)c; if (d) *d = 0; return E_NOTIMPL; }
static const IBindInfoVtbl_ kFbiVtbl = { fbi_qi, fbi_addref, fbi_release, fbi_get, fbi_str };

struct start_ctx { IProt *prot; FakeSink *sink; FakeBindInfo *bi; };
static void call_proto_start(void *arg)
{
    struct start_ctx *c = (struct start_ctx *)arg;
    c->prot->lpVtbl->Start(c->prot, L"http://127.0.0.1:1/h34dlk07", c->sink, c->bi, 0x10u /* PI_FORCE_ASYNC */, 0);
}

static void test_http_proto_start_abort(void)
{
    IProt *prot = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&prot);
    CHECK(SUCCEEDED(hr) && prot != NULL, "CoCreateInstance HttpProtocol failed: 0x%08lx", (unsigned long)hr);
    if (!prot) return;

    FakeSink sink = { &kFsVtbl, 1 };
    FakeBindInfo bi = { &kFbiVtbl, 1, 1 };
    struct start_ctx ctx = { prot, &sink, &bi };

    /* SEH unwind inside GetBindInfo */
    CHECK(unwinds(call_proto_start, &ctx), "HttpProtocol::Start GetBindInfo unwind failed");
    CHECK(sink.refs == 1, "after Start unwind sink.refs=%ld expected 1", (long)sink.refs);

    /* Rapid async Start -> Abort -> Terminate cycles (exercises worker_ready_ + UnwindUndo disarm) */
    bi.throw_on_get = 0;
    for (int i = 0; i < 16; i++) {
        hr = prot->lpVtbl->Start(prot, L"http://127.0.0.1:1/h34dlk07", &sink, &bi, 0x10u /* PI_FORCE_ASYNC */, 0);
        CHECK(hr == S_OK || hr == E_PENDING, "async Start iter=%d hr=0x%08lx", i, (unsigned long)hr);
        prot->lpVtbl->Abort(prot, E_ABORT, 0);
        prot->lpVtbl->Terminate(prot, 0);
    }
    ULONG rem = prot->lpVtbl->Release(prot);
    CHECK(rem == 0, "HttpProtocol final Release=%lu expected 0 (worker leaked ref?)", (unsigned long)rem);
    CHECK(sink.refs == 1, "HttpProtocol final sink.refs=%ld expected 1", (long)sink.refs);
}

/* ================================================================== 4. H34-CONT-03: Sharded prop_lock */

#define PROP_WINS    64
#define PROP_THREADS 8

struct prop_worker_arg {
    HWND *wins;
    int tid_idx;
    HANDLE go_ev;
    volatile LONG *errs;
};

static BOOL CALLBACK enum_prop_cb(HWND hwnd, LPWSTR str, HANDLE data, ULONG_PTR lp)
{
    (void)hwnd; (void)str; (void)data;
    int *cnt = (int *)lp;
    (*cnt)++;
    return TRUE;
}

static DWORD WINAPI prop_worker(void *param)
{
    struct prop_worker_arg *a = (struct prop_worker_arg *)param;
    WaitForSingleObject(a->go_ev, INFINITE);
    WCHAR key[64];
    for (int round = 0; round < 32; round++) {
        for (int wi = 0; wi < PROP_WINS; wi++) {
            int idx = (wi + a->tid_idx * 7) % PROP_WINS;
            HWND h = a->wins[idx];
            /* Read pre-populated string props (>8 per window -> exercises sharded prop_indices) */
            swprintf(key, 64, L"H34Prop_%d", (round + idx) % 12);
            HANDLE v = GetPropW(h, key);
            HANDLE expect = (HANDLE)(uintptr_t)(0x1000u + (uintptr_t)((idx + 1) * 100 + ((round + idx) % 12)));
            if (v != expect) InterlockedIncrement(a->errs);

            /* Read atom prop */
            HANDLE av = GetPropW(h, (LPCWSTR)(uintptr_t)(0x1200u + (round % 4)));
            HANDLE aexpect = (HANDLE)(uintptr_t)(0x2000u + (uintptr_t)((idx + 1) * 10 + (round % 4)));
            if (av != aexpect) InterlockedIncrement(a->errs);

            /* Per-thread private key set/overwrite/get/remove on shared windows */
            swprintf(key, 64, L"H34Dyn_T%d", a->tid_idx);
            HANDLE dv1 = (HANDLE)(uintptr_t)(0x50000u + (uintptr_t)(a->tid_idx * 1000 + round));
            HANDLE dv2 = (HANDLE)(uintptr_t)(0x60000u + (uintptr_t)(a->tid_idx * 1000 + round));
            if (!SetPropW(h, key, dv1)) InterlockedIncrement(a->errs);
            if (!SetPropW(h, key, dv2)) InterlockedIncrement(a->errs); /* overwrite -> atom_refs > 1 -> deferred_atoms */
            if (GetPropW(h, key) != dv2) InterlockedIncrement(a->errs);
            if (RemovePropW(h, key) != dv2) InterlockedIncrement(a->errs);
            if (GetPropW(h, key) != NULL) InterlockedIncrement(a->errs);
        }
    }
    return 0;
}

static void test_sharded_props(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H34PropTestCls1440";
    RegisterClassW(&wc);

    HWND wins[PROP_WINS];
    WCHAR key[64];
    for (int i = 0; i < PROP_WINS; i++) {
        wins[i] = CreateWindowExW(0, wc.lpszClassName, L"P", WS_OVERLAPPED, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
        CHECK(wins[i] != NULL, "CreateWindowExW[%d] failed", i);
        if (!wins[i]) continue;
        /* 12 string props (>8 -> triggers prop_index in each stripe) + 4 atom props */
        for (int p = 0; p < 12; p++) {
            swprintf(key, 64, L"H34Prop_%d", p);
            HANDLE val = (HANDLE)(uintptr_t)(0x1000u + (uintptr_t)((i + 1) * 100 + p));
            CHECK(SetPropW(wins[i], key, val), "SetPropW[%d,%d] failed", i, p);
        }
        for (int a = 0; a < 4; a++) {
            HANDLE val = (HANDLE)(uintptr_t)(0x2000u + (uintptr_t)((i + 1) * 10 + a));
            CHECK(SetPropW(wins[i], (LPCWSTR)(uintptr_t)(0x1200u + a), val), "SetPropW atom[%d,%d] failed", i, a);
        }
        int ecnt = 0;
        EnumPropsExW(wins[i], enum_prop_cb, (LPARAM)&ecnt);
        CHECK(ecnt == 16, "EnumPropsExW[%d] count=%d expected 16", i, ecnt);
    }

    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    volatile LONG errs = 0;
    struct prop_worker_arg args[PROP_THREADS];
    HANDLE ths[PROP_THREADS];
    for (int t = 0; t < PROP_THREADS; t++) {
        args[t].wins = wins;
        args[t].tid_idx = t;
        args[t].go_ev = go_ev;
        args[t].errs = &errs;
        ths[t] = CreateThread(NULL, 0, prop_worker, &args[t], 0, NULL);
        CHECK(ths[t] != NULL, "CreateThread prop_worker %d", t);
    }
    SetEvent(go_ev);
    for (int t = 0; t < PROP_THREADS; t++) {
        if (ths[t]) {
            WaitForSingleObject(ths[t], INFINITE);
            CloseHandle(ths[t]);
        }
    }
    CloseHandle(go_ev);
    CHECK(errs == 0, "concurrent sharded prop_lock workers saw %ld errors", (long)errs);

    for (int i = 0; i < PROP_WINS; i++) {
        if (wins[i]) {
            int ecnt = 0;
            EnumPropsExW(wins[i], enum_prop_cb, (LPARAM)&ecnt);
            CHECK(ecnt == 16, "post-stress EnumPropsExW[%d] count=%d expected 16", i, ecnt);
            DestroyWindow(wins[i]);
        }
    }
}

/* ================================================================== 5. H35-SC-06: AttachThreadInput BFS >64 */

#define ATTACH_THREADS 80

struct attach_worker_arg {
    HANDLE ready_ev;
    HANDLE stop_ev;
    volatile DWORD tid;
};

static DWORD WINAPI attach_worker(void *param)
{
    struct attach_worker_arg *a = (struct attach_worker_arg *)param;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE); /* materialize win32k message queue */
    a->tid = GetCurrentThreadId();
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->stop_ev, INFINITE);
    return 0;
}

static void test_attach_bfs_scaling(void)
{
    struct attach_worker_arg args[ATTACH_THREADS];
    HANDLE ths[ATTACH_THREADS];
    for (int i = 0; i < ATTACH_THREADS; i++) {
        args[i].ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        args[i].stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        args[i].tid = 0;
        ths[i] = CreateThread(NULL, 0, attach_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread attach_worker %d", i);
    }
    for (int i = 0; i < ATTACH_THREADS; i++) {
        WaitForSingleObject(args[i].ready_ev, INFINITE);
        CHECK(args[i].tid != 0, "attach_worker[%d] tid=0", i);
    }

    /* Build an 80-thread chain (>64 SBO cap) + cross/cycle edges + duplicate edge refcount */
    for (int i = 0; i < ATTACH_THREADS - 1; i++) {
        CHECK(AttachThreadInput(args[i].tid, args[i + 1].tid, TRUE),
              "AttachThreadInput chain %d->%d failed (err=%lu)", i, i + 1, (unsigned long)GetLastError());
    }
    /* Cycle edge closing ring 79->0 and cross chords to stress visited hash set */
    CHECK(AttachThreadInput(args[ATTACH_THREADS - 1].tid, args[0].tid, TRUE), "AttachThreadInput ring close failed");
    CHECK(AttachThreadInput(args[0].tid, args[40].tid, TRUE), "AttachThreadInput chord 0->40 failed");
    CHECK(AttachThreadInput(args[20].tid, args[60].tid, TRUE), "AttachThreadInput chord 20->60 failed");
    /* Duplicate edge refcount (count == 2) on 0<->1 */
    CHECK(AttachThreadInput(args[0].tid, args[1].tid, TRUE), "AttachThreadInput duplicate 0->1 failed");

    /* Verify GetGUIThreadInfo works cleanly on endpoints */
    GUITHREADINFO gi;
    memset(&gi, 0, sizeof(gi));
    gi.cbSize = sizeof(gi);
    CHECK(GetGUIThreadInfo(args[0].tid, &gi), "GetGUIThreadInfo(0) failed");
    CHECK(GetGUIThreadInfo(args[ATTACH_THREADS - 1].tid, &gi), "GetGUIThreadInfo(79) failed");

    /* Detach duplicate edge once (refcount 2 -> 1), then again (1 -> 0), then 3rd time must fail */
    CHECK(AttachThreadInput(args[0].tid, args[1].tid, FALSE), "Detach #1 of duplicate 0->1 failed");
    CHECK(AttachThreadInput(args[0].tid, args[1].tid, FALSE), "Detach #2 of duplicate 0->1 failed");
    SetLastError(0);
    CHECK(!AttachThreadInput(args[0].tid, args[1].tid, FALSE), "Detach #3 of 0->1 unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Detach #3 err=%lu expected ERROR_INVALID_PARAMETER", (unsigned long)GetLastError());

    /* Detach ring close and chords */
    CHECK(AttachThreadInput(args[ATTACH_THREADS - 1].tid, args[0].tid, FALSE), "Detach ring close failed");
    CHECK(AttachThreadInput(args[0].tid, args[40].tid, FALSE), "Detach chord 0->40 failed");
    CHECK(AttachThreadInput(args[20].tid, args[60].tid, FALSE), "Detach chord 20->60 failed");

    /* Exit half the threads while still attached -> exercises attach_thread_exit O(deg) cleanup */
    for (int i = 0; i < ATTACH_THREADS; i += 2) SetEvent(args[i].stop_ev);
    for (int i = 0; i < ATTACH_THREADS; i += 2) {
        if (ths[i]) { WaitForSingleObject(ths[i], INFINITE); CloseHandle(ths[i]); ths[i] = NULL; }
    }

    /* Remaining odd threads can still be attached/detached cleanly */
    CHECK(AttachThreadInput(args[1].tid, args[79].tid, TRUE), "Attach odd 1->79 after even exits failed");
    CHECK(AttachThreadInput(args[1].tid, args[79].tid, FALSE), "Detach odd 1->79 failed");

    /* Exit remaining threads */
    for (int i = 1; i < ATTACH_THREADS; i += 2) SetEvent(args[i].stop_ev);
    for (int i = 1; i < ATTACH_THREADS; i += 2) {
        if (ths[i]) { WaitForSingleObject(ths[i], INFINITE); CloseHandle(ths[i]); ths[i] = NULL; }
    }
    for (int i = 0; i < ATTACH_THREADS; i++) {
        CloseHandle(args[i].ready_ev);
        CloseHandle(args[i].stop_ev);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    test_mshtml_close_and_wstr();
    test_http_proto_start_abort();
    test_sharded_props();
    test_attach_bfs_scaling();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H35_P1_WEB_U32MISC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_WEB_U32MISC_1440 OK\n");
    return 0;
}
