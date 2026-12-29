/*
 * Regression test for Hunt 40 P0/P1/P2 ORPC & DevEnum fixes:
 *   1. H40-OOM-02 (src/orpc.cpp): IRpcChannelBuffer::SendReceive RW->RO partial-write clobber
 *      leaving freed dangling msg->Buffer + ChannelBase::GetDestCtx pre-check.
 *   2. H40-GCA-02 (src/devenum.cpp): DEVPKEY_Device_ContainerId / BaseContainerId on K_XUSB
 *      (interface + devnode correlation with HID, Xbox-only container) and K_PORT (COM1 must not
 *      index tt_hid_get(1) and inherit a HID device's container GUID).
 *   3. H40-GCA-03 (src/devenum.cpp): CM_Get_Device_Interface_List* returns USB & COM interfaces
 *      in a fresh process without prior SetupDiGetClassDevs.
 *   4. H40-OOM-07 (src/devenum.cpp): read_fd_all removes artificial 4 MiB silent truncation
 *      (verified via >4.2 MiB synthetic mountinfo through TitaniaDevNotifyTestMount).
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
#include <wchar.h>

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
 * 1. H40-OOM-02: src/orpc.cpp ClientChannel::SendReceive RW->RO straddle
 * ========================================================================= */
static const GUID IID_TestH40Orpc = {
    0x7a401440, 0x1111, 0x4222, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }
};
static const GUID CLSID_TestH40PS = {
    0x7a401440, 0x2222, 0x4222, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 }
};

static IRpcChannelBuffer *g_client_chan = NULL;
static void *volatile g_ro_page_in_invoke = NULL;
static volatile LONG g_invoke_hits = 0;

/* Server COM object supporting IUnknown + IID_TestH40Orpc */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} SrvObj;

static HRESULT WINAPI srv_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_TestH40Orpc)) {
        IUnknown_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI srv_ar(IUnknown *self) { return (ULONG)InterlockedIncrement(&((SrvObj *)self)->refs); }
static ULONG WINAPI srv_rel(IUnknown *self) { return (ULONG)InterlockedDecrement(&((SrvObj *)self)->refs); }
static IUnknownVtbl g_srv_vtbl = { srv_qi, srv_ar, srv_rel };

/* Custom proxy buffer capturing IRpcChannelBuffer (ClientChannel) */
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
    FakeProxyItf *p = (FakeProxyItf *)self;
    return IUnknown_QueryInterface(p->outer, riid, ppv);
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

/* Custom stub buffer returning a reply and optionally flipping a client page to PAGE_READONLY */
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
    if (g_ro_page_in_invoke) {
        DWORD oldp = 0;
        VirtualProtect(g_ro_page_in_invoke, 4096, PAGE_READONLY, &oldp);
    }
    static const char reply[] = "H40_ORPC_REPLY!";
    msg->cbBuffer = (ULONG)sizeof(reply);
    HRESULT hr = IRpcChannelBuffer_GetBuffer(ch, msg, &IID_TestH40Orpc);
    if (FAILED(hr)) return hr;
    memcpy(msg->Buffer, reply, sizeof(reply));
    return S_OK;
}
static IRpcStubBuffer *WINAPI fsb_is_iid(IRpcStubBuffer *self, REFIID riid)
{
    return IsEqualIID(riid, &IID_TestH40Orpc) ? self : NULL;
}
static ULONG WINAPI fsb_count_refs(IRpcStubBuffer *self) { return ((FakeStubBuf *)self)->srv ? 1 : 0; }
static HRESULT WINAPI fsb_dbg_qi(IRpcStubBuffer *self, void **ppv) { (void)self; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static void WINAPI fsb_dbg_rel(IRpcStubBuffer *self, void *pv) { (void)self; (void)pv; }

static IRpcStubBufferVtbl g_fsb_vtbl = {
    fsb_qi, fsb_ar, fsb_rel, fsb_connect, fsb_disconnect,
    fsb_invoke, fsb_is_iid, fsb_count_refs, fsb_dbg_qi, fsb_dbg_rel
};

/* Custom IPSFactoryBuffer */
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
    WaitForSingleObject(c->done, 10000);
    CoUninitialize();
    return 0;
}

static void test_h40_oom02_orpc(void)
{
    FakePSFactory psf = { &g_fps_vtbl, 1 };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestH40PS, (IUnknown *)&psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&IID_TestH40Orpc, &CLSID_TestH40PS);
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
    hr = IUnknown_QueryInterface(unk, &IID_TestH40Orpc, (void **)&itf);
    CHECK(SUCCEEDED(hr) && itf != NULL && g_client_chan != NULL,
          "QI IID_TestH40Orpc hr=0x%lx chan=%p", (unsigned long)hr, (void *)g_client_chan);
    if (!g_client_chan) {
        if (itf) IUnknown_Release(itf);
        IUnknown_Release(unk);
        goto cleanup;
    }

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        BYTE *p0 = pages;
        BYTE *p1 = pages + 4096;
        DWORD oldp = 0;

        /* 1a. ChannelBase::GetDestCtx pre-checks both ctx and pv before poking pv */
        CHECK(VirtualProtect(p1, 4096, PAGE_READONLY, &oldp), "VirtualProtect p1 RO (GetDestCtx)");
        void *pv_sent = (void *)(uintptr_t)0xCAFEBABEu;
        hr = IRpcChannelBuffer_GetDestCtx(g_client_chan, (DWORD *)p1, &pv_sent);
        CHECK(hr == E_POINTER && pv_sent == (void *)(uintptr_t)0xCAFEBABEu,
              "GetDestCtx(RO ctx, RW pv) expected E_POINTER + untouched pv, got hr=0x%lx pv=%p",
              (unsigned long)hr, pv_sent);
        CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "VirtualProtect p1 RW");

        /* 1b. Normal SendReceive round-trip works cleanly */
        RPCOLEMESSAGE *msg = (RPCOLEMESSAGE *)(p1 - offsetof(RPCOLEMESSAGE, cbBuffer));
        memset(msg, 0, sizeof(*msg));
        msg->cbBuffer = 8;
        msg->iMethod = 3;
        hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg, &IID_TestH40Orpc);
        CHECK(hr == S_OK && msg->Buffer != NULL, "GetBuffer normal hr=0x%lx buf=%p", (unsigned long)hr, msg->Buffer);
        if (hr == S_OK && msg->Buffer) {
            memcpy(msg->Buffer, "REQ12345", 8);
            ULONG st = 0xDEADBEEFu;
            g_ro_page_in_invoke = NULL;
            g_invoke_hits = 0;
            hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg, &st);
            CHECK(hr == S_OK && st == 0 && g_invoke_hits == 1 && msg->cbBuffer == 16 &&
                  msg->Buffer != NULL && memcmp(msg->Buffer, "H40_ORPC_REPLY!", 16) == 0,
                  "SendReceive normal failed hr=0x%lx st=0x%lx hits=%ld len=%lu",
                  (unsigned long)hr, (unsigned long)st, (long)g_invoke_hits, (unsigned long)msg->cbBuffer);
            hr = IRpcChannelBuffer_FreeBuffer(g_client_chan, msg);
            CHECK(hr == S_OK && msg->Buffer == NULL, "FreeBuffer normal hr=0x%lx buf=%p", (unsigned long)hr, msg->Buffer);
        }

        /* 1c. H40-OOM-02 P0: Buffer in RW p0, cbBuffer in p1 flipped to RO during rpc() */
        memset(msg, 0, sizeof(*msg));
        msg->cbBuffer = 8;
        msg->iMethod = 3;
        hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg, &IID_TestH40Orpc);
        CHECK(hr == S_OK && msg->Buffer != NULL, "GetBuffer straddle1 hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && msg->Buffer) {
            memcpy(msg->Buffer, "STRAD001", 8);
            msg->dataRepresentation = 0x5A5A5A5Au;
            ULONG st = 0x11223344u;
            g_ro_page_in_invoke = p1;
            g_invoke_hits = 0;
            hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg, &st);
            g_ro_page_in_invoke = NULL;
            CHECK(hr == E_POINTER && g_invoke_hits == 1,
                  "H40-OOM-02 straddle1 expected E_POINTER hits=1, got hr=0x%lx hits=%ld",
                  (unsigned long)hr, (long)g_invoke_hits);
            CHECK(msg->Buffer == NULL,
                  "H40-OOM-02 straddle1 leaked freed dangling pointer msg->Buffer=%p!", msg->Buffer);
            CHECK(msg->dataRepresentation == 0x5A5A5A5Au,
                  "H40-OOM-02 straddle1 clobbered dataRepresentation=0x%lx", (unsigned long)msg->dataRepresentation);
            CHECK(msg->cbBuffer == 0,
                  "H40-OOM-02 straddle1 unexpected cbBuffer=%lu", (unsigned long)msg->cbBuffer);
        }
        CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE, &oldp), "restore p1 RW after straddle1");

        /* 1d. Reverse straddle: dataRepresentation in RW p0, Buffer in p1 flipped to RO during rpc() */
        RPCOLEMESSAGE *msg2 = (RPCOLEMESSAGE *)(p1 - offsetof(RPCOLEMESSAGE, Buffer));
        memset(msg2, 0, sizeof(*msg2));
        msg2->cbBuffer = 8;
        msg2->iMethod = 3;
        hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg2, &IID_TestH40Orpc);
        CHECK(hr == S_OK && msg2->Buffer != NULL, "GetBuffer straddle2 hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && msg2->Buffer) {
            memcpy(msg2->Buffer, "STRAD002", 8);
            msg2->dataRepresentation = 0x5A5A5A5Au;
            ULONG st = 0x11223344u;
            g_ro_page_in_invoke = p1;
            g_invoke_hits = 0;
            hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg2, &st);
            g_ro_page_in_invoke = NULL;
            CHECK(hr == E_POINTER && g_invoke_hits == 1,
                  "H40-OOM-02 straddle2 expected E_POINTER hits=1, got hr=0x%lx hits=%ld",
                  (unsigned long)hr, (long)g_invoke_hits);
            CHECK(msg2->Buffer == NULL, "H40-OOM-02 straddle2 msg2->Buffer=%p", msg2->Buffer);
            CHECK(msg2->dataRepresentation == 0x5A5A5A5Au,
                  "H40-OOM-02 straddle2 clobbered dataRepresentation=0x%lx", (unsigned long)msg2->dataRepresentation);
        }

        /* 1e. Entry RW->RO check: p1 is still RO, valid status must not be clobbered on E_INVALIDARG */
        {
            ULONG st = 0x12345678u;
            hr = IRpcChannelBuffer_SendReceive(g_client_chan, msg2, &st);
            CHECK(hr == E_INVALIDARG && st == 0x12345678u,
                  "SendReceive entry RW->RO expected E_INVALIDARG + untouched status, got hr=0x%lx st=0x%lx",
                  (unsigned long)hr, (unsigned long)st);
            hr = IRpcChannelBuffer_GetBuffer(g_client_chan, msg2, &IID_TestH40Orpc);
            CHECK(hr == E_INVALIDARG && msg2->dataRepresentation == 0x5A5A5A5Au,
                  "GetBuffer entry RW->RO expected E_INVALIDARG + untouched msg, got hr=0x%lx", (unsigned long)hr);
        }

        (void)p0;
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
 * 2. H40-OOM-07: src/devenum.cpp read_fd_all >4 MiB mountinfo not truncated
 * ========================================================================= */
struct dev_log {
    int arrivals;
    DWORD mask;
};

static LRESULT CALLBACK dev_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DEVICECHANGE && wp == 0x8000 /* DBT_DEVICEARRIVAL */ && lp) {
        struct dev_log *log = (struct dev_log *)(uintptr_t)GetWindowLongPtrW(hw, GWLP_USERDATA);
        const DWORD *hdr = (const DWORD *)lp;
        if (log && hdr[1] == 2 /* DBT_DEVTYP_VOLUME */) {
            log->arrivals++;
            log->mask |= hdr[3];
        }
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_h40_oom07_mount_over_4mb(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *pTestMount_t)(const char *);
    pTestMount_t pTestMount = u32 ? (pTestMount_t)(void *)GetProcAddress(u32, "TitaniaDevNotifyTestMount") : NULL;
    CHECK(pTestMount != NULL, "TitaniaDevNotifyTestMount available under TITANIA_TEST_HOOKS=1");
    if (!pTestMount) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dev_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H40BigMountCls";
    RegisterClassW(&wc);

    struct dev_log log = { 0, 0 };
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H40Mount", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (!hw) return;
    SetWindowLongPtrW(hw, GWLP_USERDATA, (LONG_PTR)&log);

    WCHAR mi_w[MAX_PATH];
    char mi_unix[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    snprintf(mi_unix, sizeof(mi_unix), "/tmp/h40_big_mi_%lu.txt", (unsigned long)pid);
    swprintf(mi_w, MAX_PATH, L"Z:\\tmp\\h40_big_mi_%lu.txt", (unsigned long)pid);

    /* Reset baseline + feed initial small mountinfo */
    CHECK(pTestMount(NULL), "reset mount baseline");
    {
        HANDLE f = CreateFileW(mi_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create baseline mountinfo");
        if (f != INVALID_HANDLE_VALUE) {
            const char *base = "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n";
            DWORD wr = 0;
            WriteFile(f, base, (DWORD)strlen(base), &wr, NULL);
            CloseHandle(f);
        }
    }
    CHECK(pTestMount(mi_unix), "load baseline mountinfo");

    /* Write >4.3 MiB mountinfo with removable arrival line AFTER the 4 MiB boundary */
    {
        HANDLE f = CreateFileW(mi_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create >4MiB mountinfo");
        if (f != INVALID_HANDLE_VALUE) {
            /* Build a 4 KiB valid non-removable mountinfo line with long mount options */
            char line[4096];
            int pos = snprintf(line, sizeof(line), "20 1 8:1 / / rw,relatime");
            while (pos < 4000) {
                memcpy(line + pos, ",pad=0123456789abcdef", 21);
                pos += 21;
            }
            pos += snprintf(line + pos, sizeof(line) - (size_t)pos, " - ext4 /dev/nvme0n1p1 rw\n");
            size_t total = 0;
            while (total < (4u * 1024u * 1024u) + (256u * 1024u)) {
                DWORD wr = 0;
                CHECK(WriteFile(f, line, (DWORD)pos, &wr, NULL) && wr == (DWORD)pos, "write padding line");
                total += (size_t)pos;
            }
            const char *tail = "99 20 8:17 / /tmp/tt_h40_big_usb rw,relatime - vfat /dev/sdb1 rw\n";
            DWORD wr = 0;
            CHECK(WriteFile(f, tail, (DWORD)strlen(tail), &wr, NULL) && wr == (DWORD)strlen(tail), "write tail arrival");
            CloseHandle(f);
        }
    }
    CHECK(pTestMount(mi_unix), "feed >4MiB mountinfo");

    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);

    CHECK(log.arrivals >= 1 && log.mask != 0,
          "H40-OOM-07 >4MiB mountinfo tail arrival lost (arrivals=%d mask=0x%lx)",
          log.arrivals, (unsigned long)log.mask);

    pTestMount(NULL);
    DeleteFileW(mi_w);
    DestroyWindow(hw);
}

/* =========================================================================
 * 3 & 4. H40-GCA-03 & H40-GCA-02: cfgmgr32 interface lists & ContainerIds
 * ========================================================================= */
typedef DWORD CONFIGRET_T;
typedef DWORD DEVINST_T;
typedef ULONG DEVPROPTYPE_T;
typedef struct { GUID fmtid; ULONG pid; } DEVPROPKEY_T;

typedef CONFIGRET_T (WINAPI *pCM_Get_Device_Interface_List_SizeW_t)(ULONG *, const GUID *, const WCHAR *, ULONG);
typedef CONFIGRET_T (WINAPI *pCM_Get_Device_Interface_ListW_t)(const GUID *, const WCHAR *, WCHAR *, ULONG, ULONG);
typedef CONFIGRET_T (WINAPI *pCM_Get_Device_Interface_PropertyW_t)(const WCHAR *, const DEVPROPKEY_T *, DEVPROPTYPE_T *, BYTE *, ULONG *, ULONG);
typedef CONFIGRET_T (WINAPI *pCM_Locate_DevNodeW_t)(DEVINST_T *, const WCHAR *, ULONG);
typedef CONFIGRET_T (WINAPI *pCM_Get_DevNode_PropertyW_t)(DEVINST_T, const DEVPROPKEY_T *, DEVPROPTYPE_T *, BYTE *, ULONG *, ULONG);

static pCM_Get_Device_Interface_List_SizeW_t pCM_ListSizeW;
static pCM_Get_Device_Interface_ListW_t pCM_ListW;
static pCM_Get_Device_Interface_PropertyW_t pCM_IfacePropW;
static pCM_Locate_DevNodeW_t pCM_LocateW;
static pCM_Get_DevNode_PropertyW_t pCM_NodePropW;

static const GUID GUID_DEVIFACE_HID     = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static const GUID GUID_DEVIFACE_XUSB    = { 0xec87f1e3, 0xc13b, 0x4100, { 0xb5, 0xf7, 0x8b, 0x84, 0xd5, 0x42, 0x60, 0xcb } };
static const GUID GUID_DEVIFACE_USBDEV  = { 0xa5dcbf10, 0x6530, 0x11d2, { 0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed } };
static const GUID GUID_DEVIFACE_COMPORT = { 0x86e0d1e0, 0x8089, 0x11d0, { 0x9c, 0xe4, 0x08, 0x00, 0x3e, 0x30, 0x1f, 0x73 } };

static const DEVPROPKEY_T PKEY_INSTANCEID     = { { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256 };
static const DEVPROPKEY_T PKEY_CONTAINERID    = { { 0x8c7ed206, 0x3f8a, 0x4827, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } }, 2 };
static const DEVPROPKEY_T PKEY_BASECONTAINER  = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 38 };
static const GUID GUID_BASE_CONTAINER         = { 0, 0, 0, { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } };

static int load_cfgmgr(void)
{
    HMODULE m = LoadLibraryW(L"cfgmgr32.dll");
    CHECK(m != NULL, "LoadLibraryW(cfgmgr32.dll)");
    if (!m) return 0;
    pCM_ListSizeW = (pCM_Get_Device_Interface_List_SizeW_t)(void *)GetProcAddress(m, "CM_Get_Device_Interface_List_SizeW");
    pCM_ListW     = (pCM_Get_Device_Interface_ListW_t)(void *)GetProcAddress(m, "CM_Get_Device_Interface_ListW");
    pCM_IfacePropW= (pCM_Get_Device_Interface_PropertyW_t)(void *)GetProcAddress(m, "CM_Get_Device_Interface_PropertyW");
    pCM_LocateW   = (pCM_Locate_DevNodeW_t)(void *)GetProcAddress(m, "CM_Locate_DevNodeW");
    pCM_NodePropW = (pCM_Get_DevNode_PropertyW_t)(void *)GetProcAddress(m, "CM_Get_DevNode_PropertyW");
    CHECK(pCM_ListSizeW && pCM_ListW && pCM_IfacePropW && pCM_LocateW && pCM_NodePropW, "cfgmgr32 exports");
    return pCM_ListSizeW && pCM_ListW && pCM_IfacePropW && pCM_LocateW && pCM_NodePropW;
}

static int wcsistr_contains(const WCHAR *hay, const WCHAR *needle)
{
    size_t nl = wcslen(needle);
    for (const WCHAR *p = hay; *p; p++) {
        if (_wcsnicmp(p, needle, nl) == 0) return 1;
    }
    return 0;
}

static void test_h40_gca03_iface_list(void)
{
    if (!load_cfgmgr()) return;

    /* Must work in a fresh process WITHOUT SetupDiGetClassDevs ever being called! */
    ULONG ulen = 0;
    CONFIGRET_T cr = pCM_ListSizeW(&ulen, &GUID_DEVIFACE_USBDEV, NULL, 0);
    CHECK(cr == 0 && ulen > 2, "H40-GCA-03 USB_DEVICE ListSize cr=%lu len=%lu", (unsigned long)cr, (unsigned long)ulen);
    if (cr == 0 && ulen > 2) {
        WCHAR *buf = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ulen * sizeof(WCHAR));
        CHECK(buf != NULL, "alloc USB list");
        if (buf) {
            cr = pCM_ListW(&GUID_DEVIFACE_USBDEV, NULL, buf, ulen, 0);
            int found = 0;
            for (const WCHAR *p = buf; cr == 0 && *p; p += wcslen(p) + 1) {
                if (wcsistr_contains(p, L"vid_1234&pid_5678")) found = 1;
            }
            CHECK(cr == 0 && found, "H40-GCA-03 USB_DEVICE list missing vid_1234&pid_5678 (cr=%lu)", (unsigned long)cr);
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }

    /* COMPORT with explicit pszDeviceID BEFORE any NULL-device enumeration too! */
    ULONG clen_dev = 0;
    cr = pCM_ListSizeW(&clen_dev, &GUID_DEVIFACE_COMPORT, L"ACPI\\PNP0501\\COM1", 0);
    CHECK(cr == 0 && clen_dev > 2,
          "H40-GCA-03 COMPORT ListSize(ACPI\\PNP0501\\COM1) cr=%lu len=%lu", (unsigned long)cr, (unsigned long)clen_dev);

    ULONG clen = 0;
    cr = pCM_ListSizeW(&clen, &GUID_DEVIFACE_COMPORT, NULL, 0);
    CHECK(cr == 0 && clen > 2, "H40-GCA-03 COMPORT ListSize(NULL) cr=%lu len=%lu", (unsigned long)cr, (unsigned long)clen);
    if (cr == 0 && clen > 2) {
        WCHAR *buf = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, clen * sizeof(WCHAR));
        CHECK(buf != NULL, "alloc COM list");
        if (buf) {
            cr = pCM_ListW(&GUID_DEVIFACE_COMPORT, NULL, buf, clen, 0);
            int found = 0;
            for (const WCHAR *p = buf; cr == 0 && *p; p += wcslen(p) + 1) {
                if (wcsistr_contains(p, L"acpi#pnp0501#com1")) found = 1;
            }
            CHECK(cr == 0 && found, "H40-GCA-03 COMPORT list missing acpi#pnp0501#com1 (cr=%lu)", (unsigned long)cr);
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }
}

static int get_iface_inst_and_cid(const WCHAR *path, DEVINST_T *out_dn, GUID *out_iface_cid, GUID *out_node_cid, GUID *out_base_cid)
{
    WCHAR id[512] = { 0 };
    ULONG l = sizeof(id);
    DEVPROPTYPE_T t = 0;
    if (pCM_IfacePropW(path, &PKEY_INSTANCEID, &t, (BYTE *)id, &l, 0) != 0) return 0;
    if (pCM_LocateW(out_dn, id, 0) != 0) return 0;

    l = sizeof(GUID); t = 0;
    if (pCM_IfacePropW(path, &PKEY_CONTAINERID, &t, (BYTE *)out_iface_cid, &l, 0) != 0 || t != 13 /* DEVPROP_TYPE_GUID */)
        return 0;
    l = sizeof(GUID); t = 0;
    if (pCM_NodePropW(*out_dn, &PKEY_CONTAINERID, &t, (BYTE *)out_node_cid, &l, 0) != 0 || t != 13)
        return 0;
    l = sizeof(GUID); t = 0;
    if (pCM_NodePropW(*out_dn, &PKEY_BASECONTAINER, &t, (BYTE *)out_base_cid, &l, 0) != 0 || t != 13)
        return 0;
    return 1;
}

static void test_h40_gca02_containers(void)
{
    if (!load_cfgmgr()) return;

    /* Enumerate XUSB interfaces (from fake_xusb.py: HID-backed VID_0079&PID_0006 + Xbox-only VID_045E&PID_028E) */
    WCHAR xlist[8192] = { 0 };
    CONFIGRET_T cr = pCM_ListW(&GUID_DEVIFACE_XUSB, NULL, xlist, 8192, 0);
    CHECK(cr == 0, "XUSB CM_Get_Device_Interface_ListW cr=%lu", (unsigned long)cr);

    WCHAR gen_xusb_path[512] = { 0 }, xbox_xusb_path[512] = { 0 };
    for (const WCHAR *p = xlist; cr == 0 && *p; p += wcslen(p) + 1) {
        if (wcsistr_contains(p, L"vid_0079&pid_0006")) wcsncpy(gen_xusb_path, p, 511);
        if (wcsistr_contains(p, L"vid_045e&pid_028e")) wcsncpy(xbox_xusb_path, p, 511);
    }
    CHECK(gen_xusb_path[0] != 0, "found HID-backed XUSB pad interface");
    CHECK(xbox_xusb_path[0] != 0, "found Xbox-only XUSB pad interface");

    /* Find the corresponding HID interface for VID_0079&PID_0006 */
    WCHAR hlist[8192] = { 0 };
    cr = pCM_ListW(&GUID_DEVIFACE_HID, NULL, hlist, 8192, 0);
    CHECK(cr == 0, "HID CM_Get_Device_Interface_ListW cr=%lu", (unsigned long)cr);
    WCHAR gen_hid_path[512] = { 0 };
    for (const WCHAR *p = hlist; cr == 0 && *p; p += wcslen(p) + 1) {
        if (wcsistr_contains(p, L"vid_0079&pid_0006")) wcsncpy(gen_hid_path, p, 511);
    }
    CHECK(gen_hid_path[0] != 0, "found HID pad interface");

    GUID gen_x_ic = { 0 }, gen_x_nc = { 0 }, gen_x_bc = { 0 };
    GUID gen_h_ic = { 0 }, gen_h_nc = { 0 }, gen_h_bc = { 0 };
    DEVINST_T dn_gx = 0, dn_gh = 0;
    if (gen_xusb_path[0] && gen_hid_path[0]) {
        CHECK(get_iface_inst_and_cid(gen_xusb_path, &dn_gx, &gen_x_ic, &gen_x_nc, &gen_x_bc),
              "read HID-backed XUSB container props");
        CHECK(get_iface_inst_and_cid(gen_hid_path, &dn_gh, &gen_h_ic, &gen_h_nc, &gen_h_bc),
              "read HID pad container props");
        CHECK(!IsEqualGUID(&gen_x_ic, &GUID_BASE_CONTAINER),
              "H40-GCA-02 K_XUSB iface ContainerId must not be base container");
        CHECK(IsEqualGUID(&gen_x_ic, &gen_x_nc),
              "H40-GCA-02 K_XUSB iface ContainerId must match devnode ContainerId");
        CHECK(IsEqualGUID(&gen_x_bc, &gen_x_nc),
              "H40-GCA-02 K_XUSB BaseContainerId must match ContainerId");
        CHECK(IsEqualGUID(&gen_x_ic, &gen_h_ic) && IsEqualGUID(&gen_x_nc, &gen_h_nc),
              "H40-GCA-02 K_XUSB and paired HID must share ContainerId");
    }

    if (xbox_xusb_path[0]) {
        DEVINST_T dn_xb = 0;
        GUID xb_ic = { 0 }, xb_nc = { 0 }, xb_bc = { 0 };
        CHECK(get_iface_inst_and_cid(xbox_xusb_path, &dn_xb, &xb_ic, &xb_nc, &xb_bc),
              "read Xbox XUSB container props");
        CHECK(!IsEqualGUID(&xb_ic, &GUID_BASE_CONTAINER),
              "H40-GCA-02 Xbox K_XUSB iface ContainerId must not be base container");
        CHECK(IsEqualGUID(&xb_ic, &xb_nc) && IsEqualGUID(&xb_bc, &xb_nc),
              "H40-GCA-02 Xbox K_XUSB iface/node/BaseContainerId must match");
        CHECK(!IsEqualGUID(&xb_ic, &gen_x_ic),
              "H40-GCA-02 Xbox pad must have distinct container from HID pad");
    }

    /* Check COM1 (K_PORT, n.dev = 1): must have base container GUID, NOT tt_hid_get(1)'s container GUID! */
    WCHAR clist[4096] = { 0 };
    cr = pCM_ListW(&GUID_DEVIFACE_COMPORT, NULL, clist, 4096, 0);
    CHECK(cr == 0, "COMPORT CM_Get_Device_Interface_ListW cr=%lu", (unsigned long)cr);
    WCHAR com1_path[512] = { 0 };
    for (const WCHAR *p = clist; cr == 0 && *p; p += wcslen(p) + 1) {
        if (wcsistr_contains(p, L"acpi#pnp0501#com1")) wcsncpy(com1_path, p, 511);
    }
    CHECK(com1_path[0] != 0, "found COM1 interface");
    if (com1_path[0]) {
        DEVINST_T dn_com = 0;
        GUID com_ic = { 0 }, com_nc = { 0 }, com_bc = { 0 };
        CHECK(get_iface_inst_and_cid(com1_path, &dn_com, &com_ic, &com_nc, &com_bc),
              "read COM1 container props");
        CHECK(IsEqualGUID(&com_nc, &GUID_BASE_CONTAINER),
              "H40-GCA-02 COM1 K_PORT devnode ContainerId cross-contaminated by tt_hid_get(1)!");
        CHECK(IsEqualGUID(&com_bc, &GUID_BASE_CONTAINER),
              "H40-GCA-02 COM1 K_PORT BaseContainerId must be base container");
        CHECK(IsEqualGUID(&com_ic, &GUID_BASE_CONTAINER),
              "H40-GCA-02 COM1 K_PORT iface ContainerId must be base container");
    }
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "orpc";
    if (strcmp(mode, "orpc") == 0) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
        test_h40_oom02_orpc();
        test_h40_oom07_mount_over_4mb();
        CoUninitialize();
    } else if (strcmp(mode, "ifaces") == 0) {
        test_h40_gca03_iface_list();
    } else if (strcmp(mode, "containers") == 0) {
        test_h40_gca02_containers();
    } else {
        CHECK(0, "unknown mode: %s", mode);
    }

    if (g_fails) {
        fprintf(stderr, "test_h40_p0_orpc_dev_1440 (%s): %d FAILURES\n", mode, g_fails);
        return 1;
    }
    printf("TEST_H40_P0_ORPC_DEV_1440 %s OK\n", mode);
    return 0;
}
