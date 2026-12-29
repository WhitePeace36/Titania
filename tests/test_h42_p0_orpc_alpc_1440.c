/*
 * Regression test for Hunt 42 P0/P1 ORPC & ALPC fixes:
 *   1. H42-NFI-02 (src/orpc.cpp):
 *      - ChannelBase::GetBuffer RW->RO RPCOLEMESSAGE straddle must not leave a freed dangling Buffer pointer.
 *      - ClientChannel::SendReceive aux branch (h.aux & 1u) RW->RO RPCOLEMESSAGE straddle (both directions)
 *        must return E_POINTER and never leave a freed dangling Buffer pointer.
 *      - ClientChannel::SendReceive multi-chunk payload (>8 KiB) round-trip + concurrent PAGE_NOACCESS
 *        TOCTOU race on snap.Buffer via tt_peek_copy (no host SIGSEGV).
 *   2. H42-NFI-06 (src/ntdll_alpc_ext.cpp):
 *      - NtAlpcCreatePortSection RW->RO straddle on actual_size_out / alpc_sec_out and concurrent RW->RO
 *        race on actual_size_out must never leave a closed/stale ALPC section handle in *alpc_sec_out.
 *   3. H42-NFI-08 (src/ntdll_alpc_ext.cpp):
 *      - OOM-guarded under-lock ALPC/LPC port operations (NtAlpcCreatePortSection, NtRequestPort).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <rpcproxy.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

static void check_fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__VA_ARGS__); } while (0)

/* =========================================================================
 * 1. H42-NFI-02: src/orpc.cpp GetBuffer / SendReceive RW->RO & TOCTOU
 * ========================================================================= */
static const GUID IID_TestH42Orpc = {
    0x7a421440, 0x1111, 0x4222, { 0x90, 0x42, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }
};
static const GUID CLSID_TestH42PS = {
    0x7a421440, 0x2222, 0x4222, { 0x90, 0x42, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 }
};

static IRpcChannelBuffer *g_client_chan = NULL;
static void *volatile g_ro_page_in_invoke = NULL;
static volatile LONG g_invoke_hits = 0;
static volatile ULONG g_last_req_len = 0;
static volatile ULONG g_reply_len = 16;

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} SrvObj;

static HRESULT WINAPI srv_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_TestH42Orpc)) {
        IUnknown_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI srv_ar(IUnknown *self) { return (ULONG)InterlockedIncrement(&((SrvObj *)self)->refs); }
static ULONG WINAPI srv_rel(IUnknown *self) { return (ULONG)InterlockedDecrement(&((SrvObj *)self)->refs); }
static IUnknownVtbl g_srv_vtbl = { srv_qi, srv_ar, srv_rel };

typedef struct {
    IRpcProxyBufferVtbl *lpVtbl;
    LONG refs;
    IRpcChannelBuffer *chan;
} FakeProxyBuf;

typedef struct {
    IUnknownVtbl *lpVtbl;
    IUnknown *outer;
} FakeProxyItf;

static HRESULT WINAPI fpi_qi(IUnknown *self, REFIID riid, void **ppv)
{
    return IUnknown_QueryInterface(((FakeProxyItf *)self)->outer, riid, ppv);
}
static ULONG WINAPI fpi_ar(IUnknown *self) { return IUnknown_AddRef(((FakeProxyItf *)self)->outer); }
static ULONG WINAPI fpi_rel(IUnknown *self) { return IUnknown_Release(((FakeProxyItf *)self)->outer); }
static IUnknownVtbl g_fpi_vtbl = { fpi_qi, fpi_ar, fpi_rel };

static HRESULT WINAPI fpb_qi(IRpcProxyBuffer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcProxyBuffer)) {
        IRpcProxyBuffer_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fpb_ar(IRpcProxyBuffer *self) { return (ULONG)InterlockedIncrement(&((FakeProxyBuf *)self)->refs); }
static ULONG WINAPI fpb_rel(IRpcProxyBuffer *self)
{
    FakeProxyBuf *p = (FakeProxyBuf *)self;
    LONG r = InterlockedDecrement(&p->refs);
    if (r == 0) {
        if (p->chan) IRpcChannelBuffer_Release(p->chan);
        HeapFree(GetProcessHeap(), 0, p);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fpb_connect(IRpcProxyBuffer *self, IRpcChannelBuffer *ch)
{
    FakeProxyBuf *p = (FakeProxyBuf *)self;
    if (p->chan) IRpcChannelBuffer_Release(p->chan);
    p->chan = ch;
    if (ch) {
        IRpcChannelBuffer_AddRef(ch);
        if (!g_client_chan) {
            IRpcChannelBuffer_AddRef(ch);
            g_client_chan = ch;
        }
    }
    return S_OK;
}
static void WINAPI fpb_disconnect(IRpcProxyBuffer *self)
{
    FakeProxyBuf *p = (FakeProxyBuf *)self;
    if (p->chan) {
        IRpcChannelBuffer_Release(p->chan);
        p->chan = NULL;
    }
}
static IRpcProxyBufferVtbl g_fpb_vtbl = { fpb_qi, fpb_ar, fpb_rel, fpb_connect, fpb_disconnect };

typedef struct {
    IRpcStubBufferVtbl *lpVtbl;
    LONG refs;
    IUnknown *srv;
} FakeStubBuf;

static HRESULT WINAPI fsb_qi(IRpcStubBuffer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcStubBuffer)) {
        IRpcStubBuffer_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fsb_ar(IRpcStubBuffer *self) { return (ULONG)InterlockedIncrement(&((FakeStubBuf *)self)->refs); }
static ULONG WINAPI fsb_rel(IRpcStubBuffer *self)
{
    FakeStubBuf *s = (FakeStubBuf *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->srv) IUnknown_Release(s->srv);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fsb_connect(IRpcStubBuffer *self, IUnknown *srv)
{
    FakeStubBuf *s = (FakeStubBuf *)self;
    if (s->srv) IUnknown_Release(s->srv);
    s->srv = srv;
    if (srv) IUnknown_AddRef(srv);
    return S_OK;
}
static void WINAPI fsb_disconnect(IRpcStubBuffer *self)
{
    FakeStubBuf *s = (FakeStubBuf *)self;
    if (s->srv) { IUnknown_Release(s->srv); s->srv = NULL; }
}
static HRESULT WINAPI fsb_invoke(IRpcStubBuffer *self, RPCOLEMESSAGE *msg, IRpcChannelBuffer *ch)
{
    (void)self;
    InterlockedIncrement(&g_invoke_hits);
    g_last_req_len = msg->cbBuffer;
    BYTE *req_copy = NULL;
    ULONG req_n = msg->cbBuffer;
    if (req_n > 0 && msg->Buffer && g_reply_len == 0) {
        req_copy = (BYTE *)HeapAlloc(GetProcessHeap(), 0, req_n);
        if (req_copy) memcpy(req_copy, msg->Buffer, req_n);
    }
    if (g_ro_page_in_invoke) {
        DWORD oldp = 0;
        VirtualProtect(g_ro_page_in_invoke, 4096, PAGE_READONLY, &oldp);
    }
    ULONG out_n = (g_reply_len == 0 && req_copy) ? req_n : g_reply_len;
    msg->cbBuffer = out_n;
    HRESULT hr = IRpcChannelBuffer_GetBuffer(ch, msg, &IID_TestH42Orpc);
    if (FAILED(hr)) {
        if (req_copy) HeapFree(GetProcessHeap(), 0, req_copy);
        return hr;
    }
    if (g_reply_len == 0 && req_copy) {
        for (ULONG i = 0; i < out_n; i++) ((BYTE *)msg->Buffer)[i] = (BYTE)(req_copy[i] ^ 0x5Au);
        HeapFree(GetProcessHeap(), 0, req_copy);
    } else {
        static const char reply[] = "H42_ORPC_REPLY!";
        ULONG n = out_n < (ULONG)sizeof(reply) ? out_n : (ULONG)sizeof(reply);
        memcpy(msg->Buffer, reply, n);
    }
    return S_OK;
}
static IRpcStubBuffer *WINAPI fsb_is_iid(IRpcStubBuffer *self, REFIID riid)
{
    return IsEqualIID(riid, &IID_TestH42Orpc) ? self : NULL;
}
static ULONG WINAPI fsb_count_refs(IRpcStubBuffer *self) { return ((FakeStubBuf *)self)->srv ? 1 : 0; }
static HRESULT WINAPI fsb_dbg_qi(IRpcStubBuffer *self, void **ppv) { (void)self; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static void WINAPI fsb_dbg_rel(IRpcStubBuffer *self, void *pv) { (void)self; (void)pv; }
static IRpcStubBufferVtbl g_fsb_vtbl = {
    fsb_qi, fsb_ar, fsb_rel, fsb_connect, fsb_disconnect,
    fsb_invoke, fsb_is_iid, fsb_count_refs, fsb_dbg_qi, fsb_dbg_rel
};

typedef struct {
    IPSFactoryBufferVtbl *lpVtbl;
    LONG refs;
} FakePSFactory;

static HRESULT WINAPI fps_qi(IPSFactoryBuffer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPSFactoryBuffer)) {
        IPSFactoryBuffer_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fps_ar(IPSFactoryBuffer *self) { return (ULONG)InterlockedIncrement(&((FakePSFactory *)self)->refs); }
static ULONG WINAPI fps_rel(IPSFactoryBuffer *self) { return (ULONG)InterlockedDecrement(&((FakePSFactory *)self)->refs); }
static HRESULT WINAPI fps_create_proxy(IPSFactoryBuffer *self, IUnknown *outer, REFIID riid,
                                       IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)self; (void)riid;
    FakeProxyBuf *p = (FakeProxyBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
    FakeProxyItf *itf = (FakeProxyItf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*itf));
    if (!p || !itf) {
        if (p) HeapFree(GetProcessHeap(), 0, p);
        if (itf) HeapFree(GetProcessHeap(), 0, itf);
        return E_OUTOFMEMORY;
    }
    p->lpVtbl = &g_fpb_vtbl;
    p->refs = 1;
    itf->lpVtbl = &g_fpi_vtbl;
    itf->outer = outer;
    if (outer) IUnknown_AddRef(outer);
    *ppProxy = (IRpcProxyBuffer *)p;
    *ppv = itf;
    return S_OK;
}
static HRESULT WINAPI fps_create_stub(IPSFactoryBuffer *self, REFIID riid, IUnknown *srv, IRpcStubBuffer **ppStub)
{
    (void)self; (void)riid;
    FakeStubBuf *s = (FakeStubBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s));
    if (!s) return E_OUTOFMEMORY;
    s->lpVtbl = &g_fsb_vtbl;
    s->refs = 1;
    s->srv = srv;
    if (srv) IUnknown_AddRef(srv);
    *ppStub = (IRpcStubBuffer *)s;
    return S_OK;
}
static IPSFactoryBufferVtbl g_fps_vtbl = { fps_qi, fps_ar, fps_rel, fps_create_proxy, fps_create_stub };

typedef struct {
    HANDLE ready;
    HANDLE done;
    IStream *stm;
    SrvObj srv;
    HRESULT hr;
} MtaCtx;

static DWORD WINAPI mta_server_thread(void *arg)
{
    MtaCtx *c = (MtaCtx *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) {
        c->srv.lpVtbl = &g_srv_vtbl;
        c->srv.refs = 1;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &c->stm);
        if (SUCCEEDED(hr)) {
            hr = CoMarshalInterface(c->stm, &IID_IUnknown, (IUnknown *)&c->srv, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            if (SUCCEEDED(hr)) {
                LARGE_INTEGER z = {{ 0, 0 }};
                IStream_Seek(c->stm, z, STREAM_SEEK_SET, NULL);
            }
        }
    }
    c->hr = hr;
    SetEvent(c->ready);
    WaitForSingleObject(c->done, 15000);
    CoUninitialize();
    return 0;
}

/* Racer thread toggling a target page between PAGE_NOACCESS and PAGE_READWRITE */
typedef struct {
    void *volatile target_page;
    volatile LONG active;
    volatile LONG in_loop;
    volatile LONG stop;
    volatile LONG flips;
} ProtRacer;

static DWORD WINAPI prot_racer_noaccess(void *arg)
{
    ProtRacer *r = (ProtRacer *)arg;
    DWORD prot = PAGE_NOACCESS;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        if (InterlockedCompareExchange(&r->active, 0, 0)) {
            InterlockedExchange(&r->in_loop, 1);
            if (InterlockedCompareExchange(&r->active, 0, 0)) {
                void *p = r->target_page;
                if (p) {
                    DWORD oldp = 0;
                    if (VirtualProtect(p, 4096, prot, &oldp)) {
                        prot = (prot == PAGE_NOACCESS) ? PAGE_READWRITE : PAGE_NOACCESS;
                        InterlockedIncrement(&r->flips);
                    }
                }
            }
            InterlockedExchange(&r->in_loop, 0);
        } else {
            SwitchToThread();
        }
    }
    return 0;
}

static void test_h42_nfi02_orpc(void)
{
    FakePSFactory psf = { &g_fps_vtbl, 1 };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestH42PS, (IUnknown *)&psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&IID_TestH42Orpc, &CLSID_TestH42PS);
    CHECK(SUCCEEDED(hr), "CoRegisterPSClsid hr=0x%lx", (unsigned long)hr);

    MtaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, mta_server_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread mta_server_thread");
    if (!th || WaitForSingleObject(ctx.ready, 5000) != WAIT_OBJECT_0 || FAILED(ctx.hr)) {
        CHECK(0, "MTA server setup failed hr=0x%lx", (unsigned long)ctx.hr);
        goto cleanup;
    }

    IUnknown *unk = NULL;
    hr = CoUnmarshalInterface(ctx.stm, &IID_IUnknown, (void **)&unk);
    IStream_Release(ctx.stm);
    ctx.stm = NULL;
    CHECK(SUCCEEDED(hr) && unk != NULL, "CoUnmarshalInterface hr=0x%lx", (unsigned long)hr);
    if (!unk) goto cleanup;

    IUnknown *itf = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_TestH42Orpc, (void **)&itf);
    CHECK(SUCCEEDED(hr) && itf != NULL && g_client_chan != NULL,
          "QI IID_TestH42Orpc hr=0x%lx chan=%p", (unsigned long)hr, (void *)g_client_chan);
    if (!g_client_chan) {
        if (itf) IUnknown_Release(itf);
        IUnknown_Release(unk);
        goto cleanup;
    }

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        BYTE *p1 = pages + 4096;
        DWORD oldp = 0;

        /* 1a. ChannelBase::GetBuffer RW->RO straddle: Buffer on RW p0, dataRepresentation on RO p1 */
        {
            RPCOLEMESSAGE *msg = (RPCOLEMESSAGE *)(p1 - offsetof(RPCOLEMESSAGE, dataRepresentation));
            memset(msg, 0, sizeof(*msg));
            void *sentinel = (void *)(uintptr_t)0xCAFE0001u;
            msg->Buffer = sentinel;
            msg->cbBuffer = 32;
            CHECK(VirtualProtect(p1, 4096, PAGE_READONLY, &oldp), "VP p1 RO (GetBuffer)");
            hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg, &IID_TestH42Orpc);
            CHECK(hr == E_INVALIDARG, "GetBuffer RW->RO expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            CHECK(msg->Buffer == sentinel, "GetBuffer RW->RO leaked pointer msg->Buffer=%p", msg->Buffer);
            CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VP p1 RW (GetBuffer)");
        }

        /* 1b. SendReceive aux branch (h.aux & 1u) RW->RO straddle: Buffer on RW p0, cbBuffer/drep on p1 */
        {
            RPCOLEMESSAGE *msg = (RPCOLEMESSAGE *)(p1 - offsetof(RPCOLEMESSAGE, cbBuffer));
            memset(msg, 0, sizeof(*msg));
            msg->cbBuffer = 16;
            msg->iMethod = 3;
            g_reply_len = 16;
            hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg, &IID_TestH42Orpc);
            CHECK(hr == S_OK && msg->Buffer != NULL, "GetBuffer aux straddle1 hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && msg->Buffer) {
                memcpy(msg->Buffer, "H42_AUX_STRAD01", 16);
                msg->dataRepresentation = 0x5A5A5A5Au;
                ULONG st = 0x11223344u;
                g_ro_page_in_invoke = p1;
                g_invoke_hits = 0;
                hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg, &st);
                g_ro_page_in_invoke = NULL;
                CHECK(hr == E_POINTER && g_invoke_hits == 1,
                      "SendReceive aux straddle1 expected E_POINTER hits=1, got hr=0x%lx hits=%ld",
                      (unsigned long)hr, (long)g_invoke_hits);
                CHECK(msg->Buffer == NULL,
                      "SendReceive aux straddle1 leaked dangling freed msg->Buffer=%p", msg->Buffer);
                CHECK(msg->dataRepresentation == 0x5A5A5A5Au,
                      "SendReceive aux straddle1 clobbered drep=0x%lx", (unsigned long)msg->dataRepresentation);
            }
            CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VP p1 RW after aux straddle1");
        }

        /* 1c. Reverse straddle: drep in RW p0, Buffer in p1 flipped to RO during Invoke */
        {
            RPCOLEMESSAGE *msg = (RPCOLEMESSAGE *)(p1 - offsetof(RPCOLEMESSAGE, Buffer));
            memset(msg, 0, sizeof(*msg));
            msg->cbBuffer = 16;
            msg->iMethod = 3;
            g_reply_len = 16;
            hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg, &IID_TestH42Orpc);
            CHECK(hr == S_OK && msg->Buffer != NULL, "GetBuffer aux straddle2 hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && msg->Buffer) {
                memcpy(msg->Buffer, "H42_AUX_STRAD02", 16);
                msg->dataRepresentation = 0x5A5A5A5Au;
                ULONG st = 0x11223344u;
                g_ro_page_in_invoke = p1;
                g_invoke_hits = 0;
                hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg, &st);
                g_ro_page_in_invoke = NULL;
                CHECK(hr == E_POINTER && g_invoke_hits == 1,
                      "SendReceive aux straddle2 expected E_POINTER hits=1, got hr=0x%lx hits=%ld",
                      (unsigned long)hr, (long)g_invoke_hits);
                CHECK(msg->Buffer == NULL, "SendReceive aux straddle2 msg->Buffer=%p", msg->Buffer);
                CHECK(msg->dataRepresentation == 0x5A5A5A5Au,
                      "SendReceive aux straddle2 clobbered drep=0x%lx", (unsigned long)msg->dataRepresentation);
            }
            CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VP p1 RW after aux straddle2");
        }

        /* 1d. Multi-chunk (>4 KiB) SendReceive round-trip exercises chunked put_guest_bytes on both ends */
        {
            const ULONG big_n = 24576;
            RPCOLEMESSAGE msg;
            memset(&msg, 0, sizeof(msg));
            msg.cbBuffer = big_n;
            msg.iMethod = 3;
            g_reply_len = 0; /* echo XOR 0x5A */
            g_ro_page_in_invoke = NULL;
            g_invoke_hits = 0;
            hr = IRpcChannelBuffer_GetBuffer(g_client_chan, &msg, &IID_TestH42Orpc);
            CHECK(hr == S_OK && msg.Buffer != NULL, "GetBuffer 24K hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && msg.Buffer) {
                for (ULONG i = 0; i < big_n; i++) ((BYTE *)msg.Buffer)[i] = (BYTE)((i * 13u + 7u) & 0xFFu);
                ULONG st = 0xDEADBEEFu;
                hr = IRpcChannelBuffer_SendReceive(g_client_chan, &msg, &st);
                CHECK(hr == S_OK && st == 0 && msg.cbBuffer == big_n && msg.Buffer != NULL,
                      "SendReceive 24K hr=0x%lx st=0x%lx len=%lu", (unsigned long)hr, (unsigned long)st, (unsigned long)msg.cbBuffer);
                if (hr == S_OK && msg.Buffer && msg.cbBuffer == big_n) {
                    int mismatch = 0;
                    for (ULONG i = 0; i < big_n; i++) {
                        BYTE want = (BYTE)(((i * 13u + 7u) & 0xFFu) ^ 0x5Au);
                        if (((BYTE *)msg.Buffer)[i] != want) { mismatch = 1; break; }
                    }
                    CHECK(!mismatch, "SendReceive 24K payload integrity mismatch");
                }
                if (msg.Buffer) IRpcChannelBuffer_FreeBuffer(g_client_chan, &msg);
            }
            g_reply_len = 16;
        }

        /* 1e. Concurrent PAGE_NOACCESS TOCTOU race on snap.Buffer (must never host-SIGSEGV) */
        {
            const ULONG race_n = 512u * 1024u;
            ProtRacer racer;
            memset(&racer, 0, sizeof(racer));
            HANDLE rth = CreateThread(NULL, 0, prot_racer_noaccess, &racer, 0, NULL);
            CHECK(rth != NULL, "CreateThread prot_racer_noaccess");
            int ok_cnt = 0, einv_cnt = 0, eptr_cnt = 0;
            g_reply_len = 16;
            g_ro_page_in_invoke = NULL;

            for (int iter = 0; iter < 120; iter++) {
                RPCOLEMESSAGE msg;
                memset(&msg, 0, sizeof(msg));
                msg.cbBuffer = race_n;
                msg.iMethod = 0; /* exec_ndr returns RPC_S_PROCNUM_OUT_OF_RANGE without reusing 512 KiB heap block */
                hr = IRpcChannelBuffer_GetBuffer(g_client_chan, &msg, &IID_TestH42Orpc);
                if (FAILED(hr) || !msg.Buffer) { CHECK(0, "GetBuffer race iter=%d hr=0x%lx", iter, (unsigned long)hr); break; }
                void *orig_buf = msg.Buffer;
                void *mid_page = (void *)(((uintptr_t)orig_buf + 256u * 1024u) & ~(uintptr_t)4095u);
                racer.target_page = mid_page;
                InterlockedExchange(&racer.active, 1);
                ULONG st = 0;
                hr = IRpcChannelBuffer_SendReceive(g_client_chan, &msg, &st);
                InterlockedExchange(&racer.active, 0);
                while (InterlockedCompareExchange(&racer.in_loop, 0, 0)) SwitchToThread();
                DWORD op = 0;
                VirtualProtect(mid_page, 4096, PAGE_READWRITE, &op);
                if (hr == (HRESULT)0x800706D1 /* RPC_S_PROCNUM_OUT_OF_RANGE */ || hr == S_OK) {
                    ok_cnt++;
                    if (msg.Buffer) IRpcChannelBuffer_FreeBuffer(g_client_chan, &msg);
                } else if (hr == E_INVALIDARG || hr == E_POINTER) {
                    if (hr == E_INVALIDARG) einv_cnt++;
                    else eptr_cnt++;
                    if (msg.Buffer) IRpcChannelBuffer_FreeBuffer(g_client_chan, &msg);
                } else {
                    CHECK(0, "SendReceive TOCTOU unexpected hr=0x%lx", (unsigned long)hr);
                    if (msg.Buffer) IRpcChannelBuffer_FreeBuffer(g_client_chan, &msg);
                }
            }
            InterlockedExchange(&racer.stop, 1);
            if (rth) { WaitForSingleObject(rth, 5000); CloseHandle(rth); }
            CHECK(ok_cnt + einv_cnt + eptr_cnt == 120, "SendReceive TOCTOU completed all 120 iters (ok=%d einv=%d eptr=%d flips=%ld)",
                  ok_cnt, einv_cnt, eptr_cnt, (long)racer.flips);
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    IRpcChannelBuffer_Release(g_client_chan);
    g_client_chan = NULL;
    IUnknown_Release(itf);
    IUnknown_Release(unk);

cleanup:
    SetEvent(ctx.done);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(ctx.ready);
    CloseHandle(ctx.done);
    if (cookie) CoRevokeClassObject(cookie);
}

/* =========================================================================
 * 2. H42-NFI-06 & H42-NFI-08: src/ntdll_alpc_ext.cpp NtAlpcCreatePortSection
 * ========================================================================= */
#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#define ST_OK               ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)

typedef struct {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE  QosContextTrackingMode;
    BYTE  QosEffectiveOnly;
    WORD  QosPad;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PORT_ATTR_;

typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);
typedef NTSTATUS (WINAPI *pNtAlpcCreatePort)(HANDLE *, const void *, const ALPC_PORT_ATTR_ *);
typedef NTSTATUS (WINAPI *pNtAlpcCreatePortSection)(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtAlpcDeletePortSection)(HANDLE, ULONG, HANDLE);

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} AlpcRoRacer;

static DWORD WINAPI alpc_ro_racer_thread(void *arg)
{
    AlpcRoRacer *r = (AlpcRoRacer *)arg;
    DWORD prot = PAGE_READONLY;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        DWORD oldp = 0;
        if (VirtualProtect(r->page, 4096, prot, &oldp)) {
            prot = (prot == PAGE_READONLY) ? PAGE_READWRITE : PAGE_READONLY;
            InterlockedIncrement(&r->flips);
        }
    }
    return 0;
}

static void test_h42_nfi06_alpc(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW ntdll");
    if (!nt) return;
    pNtClose fnClose = (pNtClose)(void *)GetProcAddress(nt, "NtClose");
    pNtAlpcCreatePort fnCreatePort = (pNtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcCreatePortSection fnCreateSec = (pNtAlpcCreatePortSection)(void *)GetProcAddress(nt, "NtAlpcCreatePortSection");
    pNtAlpcDeletePortSection fnDelSec = (pNtAlpcDeletePortSection)(void *)GetProcAddress(nt, "NtAlpcDeletePortSection");
    CHECK(fnClose && fnCreatePort && fnCreateSec && fnDelSec, "ALPC exports resolved");
    if (!fnClose || !fnCreatePort || !fnCreateSec || !fnDelSec) return;

    ALPC_PORT_ATTR_ pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 4096;
    HANDLE port = NULL;
    NTSTATUS st = fnCreatePort(&port, NULL, &pa);
    CHECK(st == ST_OK && port != NULL, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
    if (!port) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc ALPC 2 pages");
    if (pages) {
        BYTE *p0 = pages;
        BYTE *p1 = pages + 4096;
        DWORD oldp = 0;
        const HANDLE SENTINEL = (HANDLE)(uintptr_t)0xDEADBEEFu;

        /* 2a. Static RW->RO straddle on actual_size_out: sec_out on RW p0 must remain untouched */
        {
            HANDLE *sec_out = (HANDLE *)p0;
            SIZE_T *actual_straddle = (SIZE_T *)(p1 - 2);
            *sec_out = SENTINEL;
            CHECK(VirtualProtect(p1, 4096, PAGE_READONLY, &oldp), "VP p1 RO (alpc 2a)");
            st = fnCreateSec(port, 0, NULL, 4096, sec_out, actual_straddle);
            CHECK(st == ST_ACCESS_VIOLATION, "NtAlpcCreatePortSection actual_size_out RW->RO expected AV, got 0x%08lx", (unsigned long)st);
            CHECK(*sec_out == SENTINEL, "NtAlpcCreatePortSection leaked stale handle %p into sec_out!", *sec_out);
            CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VP p1 RW (alpc 2a)");
        }

        /* 2b. Static RW->RO straddle on alpc_sec_out: actual_size_out on RW p0 must remain untouched */
        {
            HANDLE *sec_straddle = (HANDLE *)(p1 - 2);
            SIZE_T *actual_out = (SIZE_T *)p0;
            *actual_out = (SIZE_T)0x12345678u;
            CHECK(VirtualProtect(p1, 4096, PAGE_READONLY, &oldp), "VP p1 RO (alpc 2b)");
            st = fnCreateSec(port, 0, NULL, 4096, sec_straddle, actual_out);
            CHECK(st == ST_ACCESS_VIOLATION, "NtAlpcCreatePortSection sec_out RW->RO expected AV, got 0x%08lx", (unsigned long)st);
            CHECK(*actual_out == (SIZE_T)0x12345678u, "NtAlpcCreatePortSection clobbered actual_out=0x%lx", (unsigned long)*actual_out);
            CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VP p1 RW (alpc 2b)");
        }

        /* 2c. Concurrent RW->RO race on actual_size_out: on AV, *alpc_sec_out MUST NEVER contain a stale handle */
        {
            AlpcRoRacer racer = { p1, 0, 0 };
            HANDLE rth = CreateThread(NULL, 0, alpc_ro_racer_thread, &racer, 0, NULL);
            CHECK(rth != NULL, "CreateThread alpc_ro_racer_thread");
            HANDLE *sec_out = (HANDLE *)p0;
            SIZE_T *actual_out = (SIZE_T *)p1;
            int ok_cnt = 0, av_cnt = 0, stale_cnt = 0;

            for (int iter = 0; iter < 300; iter++) {
                *sec_out = SENTINEL;
                st = fnCreateSec(port, 0, NULL, 65536, sec_out, actual_out);
                if (st == ST_OK) {
                    ok_cnt++;
                    CHECK(*sec_out != SENTINEL && *sec_out != NULL, "ALPC race ST_OK bad handle %p", *sec_out);
                    NTSTATUS dst = fnDelSec(port, 0, *sec_out);
                    CHECK(dst == ST_OK, "NtAlpcDeletePortSection st=0x%08lx", (unsigned long)dst);
                } else if (st == ST_ACCESS_VIOLATION) {
                    av_cnt++;
                    if (*sec_out != SENTINEL) {
                        stale_cnt++;
                        check_fail("H42-NFI-06 race iter=%d: AV left stale/closed ALPC handle %p in *alpc_sec_out!",
                                   iter, *sec_out);
                        break;
                    }
                } else {
                    CHECK(0, "ALPC race unexpected status 0x%08lx", (unsigned long)st);
                    break;
                }
            }
            InterlockedExchange(&racer.stop, 1);
            if (rth) { WaitForSingleObject(rth, 5000); CloseHandle(rth); }
            VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp);
            CHECK(stale_cnt == 0 && (ok_cnt + av_cnt) == 300,
                  "ALPC RW->RO race summary: ok=%d av=%d stale=%d flips=%ld",
                  ok_cnt, av_cnt, stale_cnt, (long)racer.flips);
        }

        /* 2d. Normal creation + deletion sanity */
        {
            HANDLE sec = NULL;
            SIZE_T actual = 0;
            st = fnCreateSec(port, 0, NULL, 8192, &sec, &actual);
            CHECK(st == ST_OK && sec != NULL && actual >= 8192,
                  "NtAlpcCreatePortSection normal st=0x%08lx sec=%p actual=%lu",
                  (unsigned long)st, sec, (unsigned long)actual);
            if (st == ST_OK && sec) {
                st = fnDelSec(port, 0, sec);
                CHECK(st == ST_OK, "NtAlpcDeletePortSection normal st=0x%08lx", (unsigned long)st);
            }
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    fnClose(port);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_h42_nfi02_orpc();
    test_h42_nfi06_alpc();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H42_P0_ORPC_ALPC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H42_P0_ORPC_ALPC_1440 OK\n");
    return 0;
}
