/*
 * Regression test for Hunt-16 H16G-4 / SIB-H16SP-12 / H16G-21(marshal)
 * and COM marshaling perf sanity:
 *   1. Ole32StubBuffer::Invoke with PAGE_READONLY RPCOLEMESSAGE and PAGE_READONLY msg->Buffer
 *      (IPersist, IOleWindow, ITypeLib) -> must return E_POINTER instead of crashing.
 *   2. Ole32StubBuffer::Invoke & Ole32ProxyBuffer (IPersist / IOleWindow) SEH unwind ->
 *      must release pinned server/channel refs on unwind (no COM refcount leak).
 *   3. Ole32StubBuffer::Connect & Ole32ProxyBuffer::Connect re-entrant self-release (SelfPin) ->
 *      must not UAF and must drop the newly acquired ref when stub/proxy dies at Connect return.
 *   4. Ole32ProxyBuffer (IPersist / IOleWindow) unreadable msg.Buffer -> RPC_X_BAD_STUB_DATA,
 *      and post-AppCall PAGE_READONLY out-ptr (clsid / phwnd / QueryInterface *out) -> E_POINTER.
 *   5. CoGetMarshalSizeMax post-AppCall PAGE_READONLY *size -> E_POINTER.
 *   6. Happy-path round-trip for Ole32StubBuffer + Ole32ProxyBuffer (IPersist, IOleWindow, ITypeLib)
 *      and DebugServerQueryInterface with PAGE_READONLY ppv -> E_POINTER.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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

#define H16_EXC 0xE0001640u

struct seh_node {
    DWORD want_code;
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
    if (r->ExceptionCode != n->want_code) return ExceptionContinueSearch;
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
    if (r->ExceptionCode != f->n->want_code) return ExceptionContinueSearch;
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

static const CLSID kCLSID_PSFactoryBuffer = { 0x00000320, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const CLSID kTestClsid = { 0x16401640, 0x1234, 0x5678, { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,0x02 } };

/* ---- Mock IPersist / IOleWindow / ITypeLib server ---- */
typedef struct MockServer {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_in_method;
    IRpcStubBuffer *disconnect_on_method;
    IRpcStubBuffer *release_on_qi;
} MockServer;

static HRESULT WINAPI ms_qi(MockServer *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (s->release_on_qi) {
        IRpcStubBuffer *st = s->release_on_qi;
        s->release_on_qi = NULL;
        IRpcStubBuffer_Release(st);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IOleWindow) || IsEqualIID(riid, &IID_ITypeLib)) {
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(MockServer *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_release(MockServer *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_get_class_id(MockServer *s, CLSID *clsid)
{
    if (s->disconnect_on_method) {
        IRpcStubBuffer *st = s->disconnect_on_method;
        s->disconnect_on_method = NULL;
        IRpcStubBuffer_Disconnect(st);
    }
    if (s->throw_in_method) RaiseException(H16_EXC, 0, 0, NULL);
    *clsid = kTestClsid;
    return S_OK;
}
static HRESULT WINAPI ms_get_window(MockServer *s, HWND *phwnd)
{
    if (s->disconnect_on_method) {
        IRpcStubBuffer *st = s->disconnect_on_method;
        s->disconnect_on_method = NULL;
        IRpcStubBuffer_Disconnect(st);
    }
    if (s->throw_in_method) RaiseException(H16_EXC, 0, 0, NULL);
    *phwnd = (HWND)(uintptr_t)0x12340;
    return S_OK;
}
static HRESULT WINAPI ms_csh(MockServer *s, BOOL f) { (void)s; (void)f; return S_OK; }
static UINT WINAPI ms_get_ti_count(MockServer *s)
{
    if (s->disconnect_on_method) {
        IRpcStubBuffer *st = s->disconnect_on_method;
        s->disconnect_on_method = NULL;
        IRpcStubBuffer_Disconnect(st);
    }
    if (s->throw_in_method) RaiseException(H16_EXC, 0, 0, NULL);
    return 42u;
}
static void *const g_persist_vtbl[] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release, (void *)ms_get_class_id };
static void *const g_window_vtbl[]  = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release, (void *)ms_get_window, (void *)ms_csh };
static void *const g_typelib_vtbl[] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release, (void *)ms_get_ti_count };

/* ---- Mock IRpcChannelBuffer ---- */
typedef struct MockChannel {
    IRpcChannelBufferVtbl *lpVtbl;
    volatile LONG refs;
    void *getbuf_ret_ptr;
    ULONG getbuf_ret_len;
    BYTE reply_buf[64];
    ULONG reply_len;
    void *send_bad_buf;
    void *flip_ro_page;
    int throw_in_send;
    IRpcProxyBuffer *disconnect_on_send;
    IRpcProxyBuffer *release_on_addref;
    IRpcStubBuffer *forward_stub;
    int free_calls;
} MockChannel;

static HRESULT WINAPI mc_qi(IRpcChannelBuffer *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcChannelBuffer)) {
        *out = This;
        InterlockedIncrement(&((MockChannel *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(IRpcChannelBuffer *This)
{
    MockChannel *c = (MockChannel *)This;
    if (c->release_on_addref) {
        IRpcProxyBuffer *p = c->release_on_addref;
        c->release_on_addref = NULL;
        IRpcProxyBuffer_Release(p);
    }
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI mc_release(IRpcChannelBuffer *This)
{
    return (ULONG)InterlockedDecrement(&((MockChannel *)This)->refs);
}
static HRESULT WINAPI mc_get_buffer(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, REFIID riid)
{
    (void)riid;
    MockChannel *c = (MockChannel *)This;
    if (c->getbuf_ret_ptr) {
        msg->Buffer = c->getbuf_ret_ptr;
        msg->cbBuffer = c->getbuf_ret_len ? c->getbuf_ret_len : msg->cbBuffer;
    } else {
        msg->Buffer = c->reply_buf;
        if (msg->cbBuffer < sizeof(c->reply_buf)) msg->cbBuffer = sizeof(c->reply_buf);
    }
    return S_OK;
}
static HRESULT WINAPI mc_send_receive(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, ULONG *status)
{
    MockChannel *c = (MockChannel *)This;
    if (status) *status = 0;
    if (c->disconnect_on_send) {
        IRpcProxyBuffer *p = c->disconnect_on_send;
        c->disconnect_on_send = NULL;
        IRpcProxyBuffer_Disconnect(p);
    }
    if (c->throw_in_send) RaiseException(H16_EXC, 0, 0, NULL);
    if (c->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(c->flip_ro_page, 4096, PAGE_READONLY, &old);
    }
    if (c->forward_stub) {
        return IRpcStubBuffer_Invoke(c->forward_stub, msg, This);
    }
    if (c->send_bad_buf) {
        msg->Buffer = c->send_bad_buf;
        msg->cbBuffer = 64;
        return S_OK;
    }
    msg->Buffer = c->reply_buf;
    msg->cbBuffer = c->reply_len;
    return S_OK;
}
static HRESULT WINAPI mc_free_buffer(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg)
{
    MockChannel *c = (MockChannel *)This;
    c->free_calls++;
    msg->Buffer = NULL;
    return S_OK;
}
static HRESULT WINAPI mc_get_dest_ctx(IRpcChannelBuffer *This, DWORD *ctx, void **pv)
{
    (void)This;
    if (ctx) *ctx = MSHCTX_INPROC;
    if (pv) *pv = NULL;
    return S_OK;
}
static HRESULT WINAPI mc_is_connected(IRpcChannelBuffer *This) { (void)This; return S_OK; }

static IRpcChannelBufferVtbl g_mc_vtbl = {
    mc_qi, mc_addref, mc_release,
    mc_get_buffer, mc_send_receive, mc_free_buffer, mc_get_dest_ctx, mc_is_connected
};

/* ---- Mock outer IUnknown for Ole32ProxyBuffer::QueryInterface post-AppCall RO test ---- */
typedef struct MockOuter {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    void *flip_ro_page;
} MockOuter;
static HRESULT WINAPI mo_qi(IUnknown *This, REFIID riid, void **out)
{
    (void)riid;
    *out = This;
    InterlockedIncrement(&((MockOuter *)This)->refs);
    return S_OK;
}
static ULONG WINAPI mo_addref(IUnknown *This)
{
    MockOuter *o = (MockOuter *)This;
    if (o->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(o->flip_ro_page, 4096, PAGE_READONLY, &old);
        o->flip_ro_page = NULL;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mo_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((MockOuter *)This)->refs); }
static IUnknownVtbl g_mo_vtbl = { mo_qi, mo_addref, mo_release };

/* ---- Mock IMarshal for CoGetMarshalSizeMax post-AppCall RO *size test ---- */
typedef struct MockMarshal {
    IMarshalVtbl *lpVtbl;
    volatile LONG refs;
    void *flip_ro_page;
} MockMarshal;
static HRESULT WINAPI mm_qi(IMarshal *This, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMarshal)) {
        *out = This;
        InterlockedIncrement(&((MockMarshal *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mm_addref(IMarshal *This) { return (ULONG)InterlockedIncrement(&((MockMarshal *)This)->refs); }
static ULONG WINAPI mm_release(IMarshal *This) { return (ULONG)InterlockedDecrement(&((MockMarshal *)This)->refs); }
static HRESULT WINAPI mm_get_unm(IMarshal *t, REFIID r, void *p, DWORD c, void *pc, DWORD f, CLSID *cl) { (void)t;(void)r;(void)p;(void)c;(void)pc;(void)f;(void)cl; return E_NOTIMPL; }
static HRESULT WINAPI mm_get_size(IMarshal *This, REFIID r, void *p, DWORD c, void *pc, DWORD f, DWORD *sz)
{
    (void)r; (void)p; (void)c; (void)pc; (void)f;
    MockMarshal *m = (MockMarshal *)This;
    if (m->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(m->flip_ro_page, 4096, PAGE_READONLY, &old);
    }
    *sz = 32;
    return S_OK;
}
static HRESULT WINAPI mm_mar(IMarshal *t, IStream *s, REFIID r, void *p, DWORD c, void *pc, DWORD f) { (void)t;(void)s;(void)r;(void)p;(void)c;(void)pc;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mm_unm(IMarshal *t, IStream *s, REFIID r, void **p) { (void)t;(void)s;(void)r;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI mm_rel(IMarshal *t, IStream *s) { (void)t;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI mm_disc(IMarshal *t, DWORD r) { (void)t;(void)r; return S_OK; }
static IMarshalVtbl g_mm_vtbl = { mm_qi, mm_addref, mm_release, mm_get_unm, mm_get_size, mm_mar, mm_unm, mm_rel, mm_disc };

/* ---- R1 forged-vtable test helpers ---- */
typedef struct FakeStreamObj {
    void *vtbl;
    LONG refs;
    void *mb;
    uint64_t pos;
    uint64_t pad[4];
} FakeStreamObj;

typedef struct FakeProxyUnkObj {
    void *vtbl;
    void *owner;
} FakeProxyUnkObj;

typedef struct ForgedMarshalObj {
    IMarshalVtbl *lpVtbl;
    volatile LONG refs;
    FakeProxyUnkObj fake_unk;
} ForgedMarshalObj;

static HRESULT WINAPI fm_qi(IMarshal *This, REFIID riid, void **out)
{
    ForgedMarshalObj *f = (ForgedMarshalObj *)This;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = &f->fake_unk;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMarshal)) {
        *out = This;
        InterlockedIncrement(&f->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fm_addref(IMarshal *This) { return (ULONG)InterlockedIncrement(&((ForgedMarshalObj *)This)->refs); }
static ULONG WINAPI fm_release(IMarshal *This) { return (ULONG)InterlockedDecrement(&((ForgedMarshalObj *)This)->refs); }
static HRESULT WINAPI fm_get_unm(IMarshal *t, REFIID r, void *p, DWORD c, void *pc, DWORD f, CLSID *cl)
{ (void)t;(void)r;(void)p;(void)c;(void)pc;(void)f; *cl = kTestClsid; return S_OK; }
static HRESULT WINAPI fm_get_size(IMarshal *t, REFIID r, void *p, DWORD c, void *pc, DWORD f, DWORD *sz)
{ (void)t;(void)r;(void)p;(void)c;(void)pc;(void)f; *sz = 4; return S_OK; }
static HRESULT WINAPI fm_mar(IMarshal *t, IStream *s, REFIID r, void *p, DWORD c, void *pc, DWORD f)
{ (void)t;(void)s;(void)r;(void)p;(void)c;(void)pc;(void)f; return S_OK; }
static HRESULT WINAPI fm_unm(IMarshal *t, IStream *s, REFIID r, void **p) { (void)t;(void)s;(void)r;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI fm_rel(IMarshal *t, IStream *s) { (void)t;(void)s; return S_OK; }
static HRESULT WINAPI fm_disc(IMarshal *t, DWORD r) { (void)t;(void)r; return S_OK; }
static IMarshalVtbl g_fm_vtbl = { fm_qi, fm_addref, fm_release, fm_get_unm, fm_get_size, fm_mar, fm_unm, fm_rel, fm_disc };

typedef struct { IStream *st; IUnknown *unk; } MarshalCallCtx;
static void call_co_marshal(void *p)
{
    MarshalCallCtx *c = (MarshalCallCtx *)p;
    CoMarshalInterface(c->st, &IID_IUnknown, c->unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
}
typedef struct { IStream *st; void **out; } UnmarshalRelCtx;
static void call_co_get_and_rel(void *p)
{
    UnmarshalRelCtx *c = (UnmarshalRelCtx *)p;
    CoGetInterfaceAndReleaseStream(c->st, &IID_IUnknown, c->out);
}
typedef struct { IStream *st; void *proxy_vtbl; } MtaUnmarshalCtx;
static DWORD WINAPI mta_unmarshal_thread(void *p)
{
    MtaUnmarshalCtx *c = (MtaUnmarshalCtx *)p;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        IUnknown *px = NULL;
        if (SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st, &IID_IUnknown, (void **)&px)) && px) {
            c->proxy_vtbl = *(void **)px;
            IUnknown_Release(px);
        }
        CoUninitialize();
    }
    return 0;
}

/* SEH call trampolines */
typedef struct { IRpcStubBuffer *stub; RPCOLEMESSAGE *msg; IRpcChannelBuffer *ch; } StubInvokeCtx;
static void call_stub_invoke(void *p)
{
    StubInvokeCtx *c = (StubInvokeCtx *)p;
    IRpcStubBuffer_Invoke(c->stub, c->msg, c->ch);
}
typedef struct { IPersist *per; CLSID *clsid; } ProxyPersistCtx;
static void call_proxy_persist(void *p)
{
    ProxyPersistCtx *c = (ProxyPersistCtx *)p;
    IPersist_GetClassID(c->per, c->clsid);
}
typedef struct { IOleWindow *win; HWND *phwnd; } ProxyWinCtx;
static void call_proxy_window(void *p)
{
    ProxyWinCtx *c = (ProxyWinCtx *)p;
    IOleWindow_GetWindow(c->win, c->phwnd);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    IPSFactoryBuffer *psf = NULL;
    hr = CoGetClassObject(&kCLSID_PSFactoryBuffer, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "CoGetClassObject(CLSID_PSFactoryBuffer): 0x%08lx", (unsigned long)hr);
    if (!psf) return 1;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noaccess != NULL, "VirtualAlloc pages");
    DWORD old_prot = 0;

    /* 1. Happy-path round-trip (IPersist, IOleWindow, ITypeLib) + DebugServerQueryInterface RO ppv */
    {
        MockServer srv = { g_persist_vtbl, 1, 0, NULL, NULL };
        IRpcStubBuffer *stub = NULL;
        hr = IPSFactoryBuffer_CreateStub(psf, &IID_IPersist, (IUnknown *)&srv, &stub);
        CHECK(hr == S_OK && stub != NULL, "CreateStub IPersist: 0x%08lx", (unsigned long)hr);

        IRpcProxyBuffer *proxy = NULL;
        IPersist *pPersist = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IPersist, &proxy, (void **)&pPersist);
        CHECK(hr == S_OK && proxy && pPersist, "CreateProxy IPersist: 0x%08lx", (unsigned long)hr);

        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 0, NULL, NULL, stub, 0 };
        hr = IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
        CHECK(hr == S_OK && ch.refs == 2, "Proxy Connect: 0x%08lx refs=%ld", (unsigned long)hr, ch.refs);

        CLSID got = {0};
        hr = IPersist_GetClassID(pPersist, &got);
        CHECK(hr == S_OK && IsEqualCLSID(&got, &kTestClsid), "IPersist round-trip: 0x%08lx", (unsigned long)hr);
        CHECK(ch.free_calls == 1, "FreeBuffer called: %d", ch.free_calls);

        /* DebugServerQueryInterface with RO ppv */
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
        hr = IRpcStubBuffer_DebugServerQueryInterface(stub, (void **)ro_page);
        CHECK(hr == E_POINTER, "DebugServerQueryInterface(RO): 0x%08lx", (unsigned long)hr);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);

        IRpcProxyBuffer_Disconnect(proxy);
        CHECK(ch.refs == 1, "Proxy Disconnect drops chan ref: %ld", ch.refs);
        IPersist_Release(pPersist);
        IRpcProxyBuffer_Release(proxy);
        IRpcStubBuffer_Release(stub);
        CHECK(srv.refs == 1, "Stub Release drops srv ref: %ld", srv.refs);
    }
    {
        /* IOleWindow round-trip */
        MockServer srv = { g_window_vtbl, 1, 0, NULL, NULL };
        IRpcStubBuffer *stub = NULL;
        IRpcProxyBuffer *proxy = NULL;
        IOleWindow *pWin = NULL;
        hr = IPSFactoryBuffer_CreateStub(psf, &IID_IOleWindow, (IUnknown *)&srv, &stub);
        CHECK(hr == S_OK && stub, "CreateStub IOleWindow: 0x%08lx", (unsigned long)hr);
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IOleWindow, &proxy, (void **)&pWin);
        CHECK(hr == S_OK && proxy && pWin, "CreateProxy IOleWindow: 0x%08lx", (unsigned long)hr);
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 0, NULL, NULL, stub, 0 };
        IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
        HWND hw = NULL;
        hr = IOleWindow_GetWindow(pWin, &hw);
        CHECK(hr == S_OK && hw == (HWND)(uintptr_t)0x12340, "IOleWindow round-trip: 0x%08lx hw=%p", (unsigned long)hr, (void *)hw);
        IRpcProxyBuffer_Disconnect(proxy);
        IOleWindow_Release(pWin);
        IRpcProxyBuffer_Release(proxy);
        IRpcStubBuffer_Release(stub);
        CHECK(srv.refs == 1 && ch.refs == 1, "IOleWindow cleanup refs srv=%ld ch=%ld", srv.refs, ch.refs);
    }

    /* 2. H16G-4a: Ole32StubBuffer::Invoke with RO RPCOLEMESSAGE and RO msg->Buffer */
    {
        MockServer srv_p = { g_persist_vtbl, 1, 0, NULL, NULL };
        MockServer srv_w = { g_window_vtbl, 1, 0, NULL, NULL };
        MockServer srv_t = { g_typelib_vtbl, 1, 0, NULL, NULL };
        IRpcStubBuffer *st_p = NULL, *st_w = NULL, *st_t = NULL;
        IPSFactoryBuffer_CreateStub(psf, &IID_IPersist, (IUnknown *)&srv_p, &st_p);
        IPSFactoryBuffer_CreateStub(psf, &IID_IOleWindow, (IUnknown *)&srv_w, &st_w);
        IPSFactoryBuffer_CreateStub(psf, &IID_ITypeLib, (IUnknown *)&srv_t, &st_t);
        CHECK(st_p && st_w && st_t, "CreateStub all 3 std IIDs");

        /* Case 2a: RPCOLEMESSAGE itself is PAGE_READONLY */
        RPCOLEMESSAGE *ro_msg = (RPCOLEMESSAGE *)ro_page;
        memset(ro_msg, 0, sizeof(*ro_msg));
        ro_msg->iMethod = 3;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 0, NULL, NULL, NULL, 0 };
        hr = IRpcStubBuffer_Invoke(st_p, ro_msg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(IPersist, RO msg) = 0x%08lx", (unsigned long)hr);
        hr = IRpcStubBuffer_Invoke(st_w, ro_msg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(IOleWindow, RO msg) = 0x%08lx", (unsigned long)hr);
        hr = IRpcStubBuffer_Invoke(st_t, ro_msg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(ITypeLib, RO msg) = 0x%08lx", (unsigned long)hr);

        /* Case 2b: RPCOLEMESSAGE writable, but ch->GetBuffer returns PAGE_READONLY msg->Buffer */
        RPCOLEMESSAGE wmsg;
        memset(&wmsg, 0, sizeof(wmsg));
        wmsg.iMethod = 3;
        ch.getbuf_ret_ptr = ro_page;
        ch.getbuf_ret_len = 64;
        hr = IRpcStubBuffer_Invoke(st_p, &wmsg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(IPersist, RO msg->Buffer) = 0x%08lx", (unsigned long)hr);
        hr = IRpcStubBuffer_Invoke(st_w, &wmsg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(IOleWindow, RO msg->Buffer) = 0x%08lx", (unsigned long)hr);
        hr = IRpcStubBuffer_Invoke(st_t, &wmsg, (IRpcChannelBuffer *)&ch);
        CHECK(hr == E_POINTER, "Stub::Invoke(ITypeLib, RO msg->Buffer) = 0x%08lx", (unsigned long)hr);

        /* Case 2c: invalid/noaccess channel pointer */
        hr = IRpcStubBuffer_Invoke(st_p, &wmsg, (IRpcChannelBuffer *)noaccess);
        CHECK(FAILED(hr), "Stub::Invoke(bad channel) failed cleanly: 0x%08lx", (unsigned long)hr);

        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        IRpcStubBuffer_Release(st_p);
        IRpcStubBuffer_Release(st_w);
        IRpcStubBuffer_Release(st_t);
        CHECK(srv_p.refs == 1 && srv_w.refs == 1 && srv_t.refs == 1, "RO Invoke cleanup refs");
    }

    /* 3. H16G-4b + SIB-H16SP-12: SEH unwind in Stub::Invoke & Proxy methods must NOT leak COM refs */
    {
        MockServer srv = { g_persist_vtbl, 1, 1, NULL, NULL };
        IRpcStubBuffer *stub = NULL;
        IPSFactoryBuffer_CreateStub(psf, &IID_IPersist, (IUnknown *)&srv, &stub);
        srv.disconnect_on_method = stub; /* drops StubBuffer's own ref before raising SEH */
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 0, NULL, NULL, NULL, 0 };
        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.iMethod = 3;
        StubInvokeCtx ctx = { stub, &msg, (IRpcChannelBuffer *)&ch };
        struct seh_node sn = { H16_EXC, 0 };
        int caught = seh_call(call_stub_invoke, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_EXC, "Stub::Invoke SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        CHECK(srv.refs == 1, "Stub::Invoke SEH unwind leaked srv ref! refs=%ld (expected 1)", srv.refs);
        IRpcStubBuffer_Release(stub);
    }
    {
        IRpcProxyBuffer *proxy = NULL;
        IPersist *pPersist = NULL;
        IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IPersist, &proxy, (void **)&pPersist);
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 1, proxy, NULL, NULL, 0 };
        IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
        CLSID clsid = {0};
        ProxyPersistCtx ctx = { pPersist, &clsid };
        struct seh_node sn = { H16_EXC, 0 };
        int caught = seh_call(call_proxy_persist, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_EXC, "Proxy IPersist SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        CHECK(ch.refs == 1, "Proxy IPersist SEH unwind leaked chan ref! refs=%ld (expected 1)", ch.refs);
        IPersist_Release(pPersist);
        IRpcProxyBuffer_Release(proxy);
    }
    {
        IRpcProxyBuffer *proxy = NULL;
        IOleWindow *pWin = NULL;
        IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IOleWindow, &proxy, (void **)&pWin);
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 1, proxy, NULL, NULL, 0 };
        IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
        HWND hw = NULL;
        ProxyWinCtx ctx = { pWin, &hw };
        struct seh_node sn = { H16_EXC, 0 };
        int caught = seh_call(call_proxy_window, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H16_EXC, "Proxy IOleWindow SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        CHECK(ch.refs == 1, "Proxy IOleWindow SEH unwind leaked chan ref! refs=%ld (expected 1)", ch.refs);
        IOleWindow_Release(pWin);
        IRpcProxyBuffer_Release(proxy);
    }

    /* 4. H16G-4c: SelfPin in Ole32StubBuffer::Connect and Ole32ProxyBuffer::Connect */
    {
        IRpcStubBuffer *stub = NULL;
        hr = IPSFactoryBuffer_CreateStub(psf, &IID_IPersist, NULL, &stub);
        CHECK(hr == S_OK && stub != NULL, "CreateStub(NULL): 0x%08lx", (unsigned long)hr);
        MockServer srv = { g_persist_vtbl, 1, 0, NULL, stub }; /* releases last ref on stub inside QI! */
        hr = IRpcStubBuffer_Connect(stub, (IUnknown *)&srv);
        CHECK(hr == S_OK, "Stub::Connect SelfPin hr=0x%08lx", (unsigned long)hr);
        /* stub was destroyed when Connect released its SelfPin, which must release srv back to 1 */
        CHECK(srv.refs == 1, "Stub::Connect SelfPin released srv after stub death: refs=%ld", srv.refs);
    }
    {
        IRpcProxyBuffer *proxy = NULL;
        IPersist *pPersist = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IPersist, &proxy, (void **)&pPersist);
        CHECK(hr == S_OK && proxy && pPersist, "CreateProxy for SelfPin: 0x%08lx", (unsigned long)hr);
        IPersist_Release(pPersist); /* proxy now has refs == 1 */
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, NULL, NULL, 0, NULL, proxy, NULL, 0 }; /* releases last ref on proxy in AddRef */
        hr = IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
        CHECK(hr == S_OK, "Proxy::Connect SelfPin hr=0x%08lx", (unsigned long)hr);
        CHECK(ch.refs == 1, "Proxy::Connect SelfPin released ch after proxy death: refs=%ld", ch.refs);
    }

    /* 5. H16G-4d: Proxy unreadable msg.Buffer + post-AppCall RO out-ptr + Proxy::QI post-AppCall RO *out */
    {
        IRpcProxyBuffer *proxy = NULL;
        IPersist *pPersist = NULL;
        IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IPersist, &proxy, (void **)&pPersist);
        MockChannel ch = { &g_mc_vtbl, 1, NULL, 0, {0}, 0, noaccess, NULL, 0, NULL, NULL, NULL, 0 };
        IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);

        /* 5a: SendReceive returns PAGE_NOACCESS msg.Buffer */
        CLSID clsid = {0};
        hr = IPersist_GetClassID(pPersist, &clsid);
        CHECK(hr == (HRESULT)0x800706F7u, "Proxy IPersist bad msg.Buffer = 0x%08lx", (unsigned long)hr);

        /* 5b: SendReceive flips clsid page to PAGE_READONLY during AppCall */
        ch.send_bad_buf = NULL;
        memcpy(ch.reply_buf, &kTestClsid, sizeof(CLSID));
        HRESULT ok_hr = S_OK;
        memcpy(ch.reply_buf + sizeof(CLSID), &ok_hr, sizeof(HRESULT));
        ch.reply_len = sizeof(CLSID) + sizeof(HRESULT);
        ch.flip_ro_page = ro_page;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        hr = IPersist_GetClassID(pPersist, (CLSID *)ro_page);
        CHECK(hr == E_POINTER, "Proxy IPersist post-AppCall RO out = 0x%08lx", (unsigned long)hr);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);

        IRpcProxyBuffer_Disconnect(proxy);
        IPersist_Release(pPersist);
        IRpcProxyBuffer_Release(proxy);
    }
    {
        /* 5c: Ole32ProxyBuffer::QueryInterface post-AppCall RO *out when aggregated */
        MockOuter outer = { &g_mo_vtbl, 1, NULL };
        IRpcProxyBuffer *proxy = NULL;
        void *iface_ptr = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psf, (IUnknown *)&outer, &IID_IPersist, &proxy, &iface_ptr);
        CHECK(hr == S_OK && proxy && iface_ptr, "CreateProxy(agg): 0x%08lx", (unsigned long)hr);
        LONG before = outer.refs;
        outer.flip_ro_page = ro_page;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        hr = IRpcProxyBuffer_QueryInterface(proxy, &IID_IPersist, (void **)ro_page);
        CHECK(hr == E_POINTER, "Proxy::QI post-AppCall RO out = 0x%08lx", (unsigned long)hr);
        CHECK(outer.refs == before, "Proxy::QI RO out undid outer AddRef: %ld vs %ld", outer.refs, before);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        IUnknown_Release((IUnknown *)iface_ptr);
        IRpcProxyBuffer_Release(proxy);
    }

    /* 6. H16G-21(marshal): CoGetMarshalSizeMax post-AppCall RO *size */
    {
        MockMarshal mm = { &g_mm_vtbl, 1, ro_page };
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        hr = CoGetMarshalSizeMax((ULONG *)ro_page, &IID_IUnknown, (IUnknown *)&mm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == E_POINTER, "CoGetMarshalSizeMax post-AppCall RO *size = 0x%08lx", (unsigned long)hr);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
    }

    /* 7. R1 review: forged g_memstream_vtbl & forged proxy-unk vtbl soundness */
    {
        /* Populate g_memstream_vtbl and obtain real Stream vtbl + real InprocProxyManager::Unk vtbl */
        MockServer srv = { g_persist_vtbl, 1, 0, NULL, NULL };
        IStream *real_st = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&srv, &real_st);
        CHECK(hr == S_OK && real_st != NULL, "seed real memstream: 0x%08lx", (unsigned long)hr);
        void *mem_vtbl = real_st ? *(void **)real_st : NULL;
        MtaUnmarshalCtx muc = { real_st, NULL };
        if (real_st) {
            HANDLE th = CreateThread(NULL, 0, mta_unmarshal_thread, &muc, 0, NULL);
            CHECK(th != NULL, "CreateThread mta_unmarshal");
            if (th) {
                while (MsgWaitForMultipleObjects(1, &th, FALSE, 10000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
                    MSG m;
                    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
                }
                CloseHandle(th);
            }
            /* Drain any async STA stub teardown posted by the MTA proxy release */
            for (int i = 0; i < 50 && srv.refs != 1; i++) {
                MSG m;
                while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
                if (srv.refs != 1) MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
            }
        }
        CHECK(mem_vtbl != NULL && muc.proxy_vtbl != NULL && srv.refs == 1,
              "got vtbls mem=%p proxy=%p refs=%ld", mem_vtbl, muc.proxy_vtbl, srv.refs);

        /* 7a: Forged g_memstream_vtbl (mb = NULL) passed to CoMarshalInterface under SEH -> no obj ref leak */
        if (mem_vtbl) {
            MockServer srv2 = { g_persist_vtbl, 1, 0, NULL, NULL };
            FakeStreamObj fake;
            memset(&fake, 0, sizeof(fake));
            fake.vtbl = mem_vtbl;
            fake.refs = 1;
            fake.mb = NULL;
            MarshalCallCtx mctx = { (IStream *)&fake, (IUnknown *)&srv2 };
            struct seh_node sn = { STATUS_ACCESS_VIOLATION, 0 };
            int caught = seh_call(call_co_marshal, &mctx, &sn);
            CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION,
                  "forged memstream CoMarshalInterface SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
            CHECK(srv2.refs == 1, "forged memstream CoMarshalInterface leaked srv ref! refs=%ld", srv2.refs);

            /* 7b: Forged g_memstream_vtbl (refs = 1, mb = NULL) passed to CoGetInterfaceAndReleaseStream */
            void *out_ptr = (void *)0x1;
            fake.refs = 1;
            hr = CoGetInterfaceAndReleaseStream((IStream *)&fake, NULL, &out_ptr);
            CHECK(hr == E_INVALIDARG && out_ptr == NULL,
                  "forged memstream CoGetInterfaceAndReleaseStream(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, out_ptr);

            fake.refs = 1;
            out_ptr = NULL;
            UnmarshalRelCtx uctx = { (IStream *)&fake, &out_ptr };
            struct seh_node sn2 = { STATUS_ACCESS_VIOLATION, 0 };
            int caught2 = seh_call(call_co_get_and_rel, &uctx, &sn2);
            CHECK(caught2 == 1 && sn2.code == STATUS_ACCESS_VIOLATION,
                  "forged memstream CoGetInterfaceAndReleaseStream(SEH) caught=%d code=0x%08lx", caught2, (unsigned long)sn2.code);
        }

        /* 7c: Guest object returning forged proxy-unk vtbl (owner = NULL) from QI(IUnknown) + custom IMarshal */
        if (muc.proxy_vtbl) {
            IStream *dst_st = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &dst_st);
            CHECK(hr == S_OK && dst_st != NULL, "CreateStreamOnHGlobal: 0x%08lx", (unsigned long)hr);
            ForgedMarshalObj fm = { &g_fm_vtbl, 1, { muc.proxy_vtbl, NULL } };
            hr = CoMarshalInterface(dst_st, &IID_IUnknown, (IUnknown *)&fm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == S_OK, "forged proxy_unk probe CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
            CHECK(fm.refs == 1, "forged proxy_unk fm refs=%ld", fm.refs);
            if (dst_st) IStream_Release(dst_st);
        }
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noaccess, 0, MEM_RELEASE);
    IPSFactoryBuffer_Release(psf);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H16_MARSHAL_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H16_MARSHAL_1440 OK (%d passed)\n", g_pass);
    return 0;
}
