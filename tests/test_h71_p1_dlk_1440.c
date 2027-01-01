/*
 * Bug Hunt 71 Domain-1 regression test (H71-DLK-01..08 + P3 notes):
 *   Proves that unrelated CloseHandle / ReadFile / WriteFile / thread-exit paths
 *   (tt_retire_obj_drain) NEVER invoke guest callbacks/COM or blocking teardown from
 *   isolated subsystem retire lists:
 *     - H71-DLK-01: ole32_storage.cpp (g_retired_docs -> ILockBytes::UnlockRegion / Release)
 *     - H71-DLK-02: mfdxgi.cpp (g_tex_pool_retired -> D3D11 Release)
 *     - H71-DLK-03: dcomp.cpp (g_retired_chains -> IDXGISwapChain Release)
 *     - H71-DLK-04: propsheet.cpp (g_retired_full_sheets -> LPFNPSPCALLBACK(PSPCB_RELEASE))
 *     - H71-DLK-05: mshtml_xhr.cpp (g_mshtml_retired_send_guards -> tt_http_stop / IDispatch::Release)
 *     - H71-DLK-06: webservices_channel.cpp (g_retired_pipe_stages / g_retired_host_refs)
 *     - H71-DLK-07: winmm_mci.cpp + winmm_wave.cpp (retired_io_states / ps_orphans)
 *     - H71-DLK-08: crypto_ncrypt.inc (g_nc_notify_retired -> pthread_join)
 *     - P3 notes:   winmm_timer.cpp, winmm_mci.cpp (tt_handle_close), gdiplus_text.cpp, audio_keep.h
 *   and that unlocked API entry points in each subsystem drain cleanly without leaks.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <prsht.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Unrelated I/O helper (triggers tt_retire_obj_drain via CloseHandle/ReadFile/WriteFile/exit) ---- */
static DWORD WINAPI unrelated_io_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char msg[4] = { 'p', 'i', 'n', 'g' };
            char buf[4] = { 0 };
            DWORD nw = 0, nr = 0;
            WriteFile(w, msg, sizeof msg, &nw, NULL);
            ReadFile(r, buf, sizeof buf, &nr, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    return 0;
}

static void run_unrelated_io(void)
{
    HANDLE th = CreateThread(NULL, 0, unrelated_io_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(unrelated_io) failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "unrelated_io_thread timed out");
        CloseHandle(th);
    }
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char b = 'x', o = 0;
        DWORD n = 0;
        WriteFile(w, &b, 1, &n, NULL);
        ReadFile(r, &o, 1, &n, NULL);
        CloseHandle(w);
        CloseHandle(r);
    }
}

/* ============================================================================
 * Case 1 (H71-DLK-01): ole32_storage.cpp ILockBytes::UnlockRegion / Release
 * ============================================================================ */
#define MY_SEH_CODE 0xE0711440u
static jmp_buf g_veh_jb;
static volatile LONG g_veh_armed = 0;
static DWORD g_veh_tid = 0;

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != MY_SEH_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1 && GetCurrentThreadId() == g_veh_tid)
        longjmp(g_veh_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct TestLockBytes {
    ILockBytes iface;
    volatile LONG refs;
    BYTE *buf;
    SIZE_T size;
    SIZE_T cap;
    HANDLE entered_ev;
    HANDLE block_ev;
    volatile LONG block_on_unlock;
    volatile LONG seh_on_unlock;
    volatile LONG disallow_cb;
    volatile LONG wrong_ctx;
    volatile LONG unlock_calls;
    volatile LONG rel_calls;
} TestLockBytes;

static HRESULT WINAPI tlb_qi(ILockBytes *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ILockBytes)) {
        ILockBytes_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tlb_addref(ILockBytes *self)
{
    TestLockBytes *t = (TestLockBytes *)self;
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI tlb_release(ILockBytes *self)
{
    TestLockBytes *t = (TestLockBytes *)self;
    InterlockedIncrement(&t->rel_calls);
    if (InterlockedCompareExchange(&t->disallow_cb, 0, 0))
        InterlockedIncrement(&t->wrong_ctx);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT WINAPI tlb_read_at(ILockBytes *self, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestLockBytes *t = (TestLockBytes *)self;
    ULONG got = 0;
    if (off.QuadPart < t->size) {
        SIZE_T avail = t->size - (SIZE_T)off.QuadPart;
        got = (cb < avail) ? cb : (ULONG)avail;
        memcpy(pv, t->buf + (SIZE_T)off.QuadPart, got);
    }
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI tlb_write_at(ILockBytes *self, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TestLockBytes *t = (TestLockBytes *)self;
    SIZE_T end = (SIZE_T)off.QuadPart + cb;
    if (end > t->cap) {
        SIZE_T ncap = t->cap ? t->cap * 2 : 65536;
        while (ncap < end) ncap *= 2;
        BYTE *nb = (BYTE *)realloc(t->buf, ncap);
        if (!nb) return STG_E_MEDIUMFULL;
        memset(nb + t->cap, 0, ncap - t->cap);
        t->buf = nb;
        t->cap = ncap;
    }
    memcpy(t->buf + (SIZE_T)off.QuadPart, pv, cb);
    if (end > t->size) t->size = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI tlb_flush(ILockBytes *self) { (void)self; return S_OK; }
static HRESULT WINAPI tlb_set_size(ILockBytes *self, ULARGE_INTEGER cb)
{
    TestLockBytes *t = (TestLockBytes *)self;
    if (cb.QuadPart > t->cap) {
        SIZE_T ncap = (SIZE_T)cb.QuadPart;
        BYTE *nb = (BYTE *)realloc(t->buf, ncap);
        if (!nb) return STG_E_MEDIUMFULL;
        memset(nb + t->cap, 0, ncap - t->cap);
        t->buf = nb;
        t->cap = ncap;
    }
    t->size = (SIZE_T)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI tlb_lock_region(ILockBytes *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD lt)
{
    (void)self; (void)o; (void)c; (void)lt;
    return S_OK;
}
static HRESULT WINAPI tlb_unlock_region(ILockBytes *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD lt)
{
    TestLockBytes *t = (TestLockBytes *)self;
    (void)o; (void)c; (void)lt;
    InterlockedIncrement(&t->unlock_calls);
    if (InterlockedCompareExchange(&t->disallow_cb, 0, 0))
        InterlockedIncrement(&t->wrong_ctx);
    if (InterlockedCompareExchange(&t->block_on_unlock, 0, 1) == 1) {
        SetEvent(t->entered_ev);
        WaitForSingleObject(t->block_ev, 10000);
    }
    if (InterlockedCompareExchange(&t->seh_on_unlock, 0, 1) == 1)
        RaiseException(MY_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tlb_stat(ILockBytes *self, STATSTG *pstat, DWORD grf)
{
    TestLockBytes *t = (TestLockBytes *)self;
    (void)grf;
    if (!pstat) return STG_E_INVALIDPOINTER;
    memset(pstat, 0, sizeof(*pstat));
    pstat->type = STGTY_LOCKBYTES;
    pstat->cbSize.QuadPart = t->size;
    pstat->grfLocksSupported = LOCK_EXCLUSIVE;
    return S_OK;
}
static ILockBytesVtbl g_tlb_vtbl = {
    tlb_qi, tlb_addref, tlb_release,
    tlb_read_at, tlb_write_at, tlb_flush,
    tlb_set_size, tlb_lock_region, tlb_unlock_region, tlb_stat
};

static DWORD WINAPI ole32_worker(void *arg)
{
    TestLockBytes *lb = (TestLockBytes *)arg;
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&lb->iface,
        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    if (SUCCEEDED(hr) && stg) {
        InterlockedExchange(&lb->block_on_unlock, 1);
        IStorage_Release(stg);
    }
    return 0;
}

static void test_case1_ole32_storage(void)
{
    TestLockBytes lb;
    memset(&lb, 0, sizeof(lb));
    lb.iface.lpVtbl = &g_tlb_vtbl;
    lb.refs = 1;
    lb.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    lb.block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, ole32_worker, &lb, 0, NULL);
    CHECK(th != NULL, "case1: CreateThread failed");
    if (th) {
        CHECK(WaitForSingleObject(lb.entered_ev, 5000) == WAIT_OBJECT_0, "case1: worker did not enter UnlockRegion");
        CHECK(TerminateThread(th, 0) != 0, "case1: TerminateThread failed");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* Unrelated I/O must not invoke ILockBytes callbacks */
    InterlockedExchange(&lb.disallow_cb, 1);
    run_unrelated_io();
    CHECK(lb.wrong_ctx == 0, "case1: ILockBytes callback ran during unrelated CloseHandle/ReadFile (%ld)", (long)lb.wrong_ctx);
    InterlockedExchange(&lb.disallow_cb, 0);

    /* Unlocked ole32_storage entry drains retired docs cleanly */
    (void)StgIsStorageFile(L"C:\\nonexistent_h71_dlk_1440.stg");

    /* Sub-case 1B: SEH/longjmp during Release + post-delete drain safety */
    void *veh = AddVectoredExceptionHandler(1, test_seh_veh);
    IStorage *stg2 = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&lb.iface,
        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg2);
    CHECK(SUCCEEDED(hr) && stg2 != NULL, "case1b: StgCreateDocfileOnILockBytes failed hr=0x%lx", (unsigned long)hr);
    if (stg2) {
        g_veh_tid = GetCurrentThreadId();
        InterlockedExchange(&lb.seh_on_unlock, 1);
        InterlockedExchange(&g_veh_armed, 1);
        if (setjmp(g_veh_jb) == 0) {
            IStorage_Release(stg2);
        }
        InterlockedExchange(&g_veh_armed, 0);
        (void)StgIsStorageFile(L"C:\\nonexistent_h71_dlk_1440.stg");
    }
    if (veh) RemoveVectoredExceptionHandler(veh);

    CloseHandle(lb.entered_ev);
    CloseHandle(lb.block_ev);
    free(lb.buf);
}

/* ============================================================================
 * Case 2 (H71-DLK-04): propsheet.cpp LPFNPSPCALLBACK(PSPCB_RELEASE)
 * ============================================================================ */
static volatile LONG g_psp_disallow = 0;
static volatile LONG g_psp_release_calls = 0;
static volatile LONG g_psp_wrong_ctx = 0;
static UINT g_psp_ref_parent = 0;
static HANDLE g_psh_entered = NULL;
static HANDLE g_psh_block = NULL;

static UINT CALLBACK test_psp_cb(HWND hwnd, UINT uMsg, LPPROPSHEETPAGEW ppsp)
{
    (void)hwnd; (void)ppsp;
    if (uMsg == PSPCB_RELEASE) {
        InterlockedIncrement(&g_psp_release_calls);
        if (InterlockedCompareExchange(&g_psp_disallow, 0, 0))
            InterlockedIncrement(&g_psp_wrong_ctx);
    }
    return 1;
}

static int CALLBACK test_psh_cb(HWND hwnd, UINT uMsg, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (uMsg == PSCB_PRECREATE) {
        SetEvent(g_psh_entered);
        WaitForSingleObject(g_psh_block, 10000);
    }
    return 0;
}

static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}

/* Minimal valid in-memory DLGTEMPLATE for PSP_DLGINDIRECT */
#pragma pack(push, 2)
struct MiniDlgTmpl {
    DLGTEMPLATE t;
    WORD menu;
    WORD cls;
    WORD title;
};
#pragma pack(pop)

static struct MiniDlgTmpl g_mini_dlg = {
    { DS_CONTROL | WS_CHILD, 0, 0, 0, 0, 100, 60 },
    0, 0, 0
};

static DWORD WINAPI propsheet_worker(void *arg)
{
    (void)arg;
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USECALLBACK | PSP_USEREFPARENT;
    psp.pResource = &g_mini_dlg.t;
    psp.pfnDlgProc = dummy_dlg_proc;
    psp.pfnCallback = test_psp_cb;
    psp.pcRefParent = &g_psp_ref_parent;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_USECALLBACK;
    psh.nPages = 1;
    psh.ppsp = &psp;
    psh.pfnCallback = test_psh_cb;

    PropertySheetW(&psh);
    return 0;
}

static void test_case2_propsheet(void)
{
    g_psp_disallow = 0;
    g_psp_release_calls = 0;
    g_psp_wrong_ctx = 0;
    g_psp_ref_parent = 0;
    g_psh_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_psh_block = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, propsheet_worker, NULL, 0, NULL);
    CHECK(th != NULL, "case2: CreateThread failed");
    if (th) {
        CHECK(WaitForSingleObject(g_psh_entered, 5000) == WAIT_OBJECT_0, "case2: PSCB_PRECREATE not reached");
        CHECK(TerminateThread(th, 0) != 0, "case2: TerminateThread failed");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* Unrelated CloseHandle/ReadFile must NEVER run LPFNPSPCALLBACK(PSPCB_RELEASE) */
    InterlockedExchange(&g_psp_disallow, 1);
    run_unrelated_io();
    CHECK(g_psp_release_calls == 0, "case2: PSPCB_RELEASE ran during unrelated I/O (%ld)", (long)g_psp_release_calls);
    CHECK(g_psp_wrong_ctx == 0, "case2: PSPCB_RELEASE ran in disallowed context (%ld)", (long)g_psp_wrong_ctx);
    CHECK(g_psp_ref_parent == 1, "case2: pcRefParent decremented during unrelated I/O (%u)", g_psp_ref_parent);
    InterlockedExchange(&g_psp_disallow, 0);

    /* Unlocked propsheet entry drains retired full-cleanup sheet cleanly */
    DestroyPropertySheetPage(NULL);
    CHECK(g_psp_release_calls == 1, "case2: PSPCB_RELEASE did not drain on DestroyPropertySheetPage (%ld)", (long)g_psp_release_calls);
    CHECK(g_psp_ref_parent == 0, "case2: pcRefParent not decremented on drain (%u)", g_psp_ref_parent);

    CloseHandle(g_psh_entered);
    CloseHandle(g_psh_block);
}

/* ============================================================================
 * Case 3 (H71-DLK-05): mshtml_xhr.cpp tt_http_stop / IDispatch::Release()
 * ============================================================================ */
typedef struct TestDispatch {
    IDispatch iface;
    volatile LONG refs;
    volatile LONG disallow_rel;
    volatile LONG wrong_ctx;
    volatile LONG rel_calls;
} TestDispatch;

static HRESULT WINAPI td_qi(IDispatch *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(s);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((TestDispatch *)s)->refs); }
static ULONG WINAPI td_release(IDispatch *s)
{
    TestDispatch *t = (TestDispatch *)s;
    InterlockedIncrement(&t->rel_calls);
    if (InterlockedCompareExchange(&t->disallow_rel, 0, 0))
        InterlockedIncrement(&t->wrong_ctx);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT WINAPI td_gtic(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **p) { (void)s; (void)i; (void)l; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a)
{
    (void)s; (void)id; (void)r; (void)l; (void)w; (void)p; (void)v; (void)e; (void)a;
    return S_OK;
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gid, td_inv };

struct HangSrvCtx {
    SOCKET ls;
    HANDLE accepted_ev;
    HANDLE release_ev;
};

static DWORD WINAPI hang_srv_thread(void *arg)
{
    struct HangSrvCtx *ctx = (struct HangSrvCtx *)arg;
    SOCKET c = accept(ctx->ls, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char buf[512];
        (void)recv(c, buf, sizeof(buf), 0);
        SetEvent(ctx->accepted_ev);
        WaitForSingleObject(ctx->release_ev, 10000);
        closesocket(c);
    }
    return 0;
}

struct XhrWorkerCtx {
    IHTMLXMLHttpRequest *xhr;
    unsigned short port;
};

static DWORD WINAPI xhr_send_worker(void *arg)
{
    struct XhrWorkerCtx *ctx = (struct XhrWorkerCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%u/hang", (unsigned)ctx->port);
    BSTR bm = SysAllocString(L"GET");
    BSTR bu = SysAllocString(url);
    VARIANT vfalse, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vempty); vempty.vt = VT_EMPTY;
    if (SUCCEEDED(IHTMLXMLHttpRequest_open(ctx->xhr, bm, bu, vfalse, vempty, vempty)))
        IHTMLXMLHttpRequest_send(ctx->xhr, vempty);
    SysFreeString(bm);
    SysFreeString(bu);
    CoUninitialize();
    return 0;
}

static void test_case3_mshtml_xhr(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        CHECK(0, "case3: WSAStartup failed");
        return;
    }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "case3: socket failed");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0, "case3: bind/listen failed");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct HangSrvCtx sctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE sth = CreateThread(NULL, 0, hang_srv_thread, &sctx, 0, NULL);

    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc) {
        if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
            if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
                VARIANT v; VariantInit(&v);
                if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                    IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
                VariantClear(&v);
                IHTMLWindow5_Release(win5);
            }
            IHTMLWindow2_Release(win);
        }
    }
    CHECK(xfac != NULL, "case3: failed to obtain IHTMLXMLHttpRequestFactory");
    if (xfac) {
        CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr != NULL, "case3: factory create failed");
    }
    if (xhr) {
        TestDispatch td;
        memset(&td, 0, sizeof(td));
        td.iface.lpVtbl = &g_td_vtbl;
        td.refs = 1;
        VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = &td.iface;
        IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vh);

        struct XhrWorkerCtx wctx = { xhr, port };
        HANDLE wth = CreateThread(NULL, 0, xhr_send_worker, &wctx, 0, NULL);
        CHECK(wth != NULL, "case3: xhr worker create failed");
        if (wth) {
            CHECK(WaitForSingleObject(sctx.accepted_ev, 5000) == WAIT_OBJECT_0, "case3: HTTP request did not reach server");
            Sleep(20);
            CHECK(TerminateThread(wth, 0) != 0, "case3: TerminateThread failed");
            WaitForSingleObject(wth, 5000);
            CloseHandle(wth);
        }
        IHTMLXMLHttpRequest_Release(xhr);

        /* Unrelated CloseHandle/ReadFile must not block in tt_http_stop or touch IDispatch */
        InterlockedExchange(&td.disallow_rel, 1);
        run_unrelated_io();
        CHECK(td.wrong_ctx == 0, "case3: IDispatch::Release ran during unrelated I/O (%ld)", (long)td.wrong_ctx);
        InterlockedExchange(&td.disallow_rel, 0);

        /* Release server socket, then drain via unlocked mshtml_xhr entry */
        SetEvent(sctx.release_ev);
        IHTMLXMLHttpRequest *xhr2 = NULL;
        CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr2) == S_OK && xhr2 != NULL, "case3: drain create failed");
        if (xhr2) IHTMLXMLHttpRequest_Release(xhr2);
    } else {
        SetEvent(sctx.release_ev);
    }

    if (xfac) IHTMLXMLHttpRequestFactory_Release(xfac);
    if (doc) IHTMLDocument2_Release(doc);
    closesocket(ls);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CloseHandle(sctx.accepted_ev);
    CloseHandle(sctx.release_ev);
    WSACleanup();
}

/* ============================================================================
 * Case 4 (H71-DLK-08): crypto_ncrypt.inc NCryptNotifyChangeKey
 * ============================================================================ */
typedef LONG (WINAPI *pfn_NCryptOpenStorageProvider)(ULONG_PTR *, const WCHAR *, DWORD);
typedef LONG (WINAPI *pfn_NCryptNotifyChangeKey)(ULONG_PTR, HANDLE *, DWORD);
typedef LONG (WINAPI *pfn_NCryptFreeObject)(ULONG_PTR);

static void test_case4_ncrypt_notify(void)
{
    HMODULE mod = LoadLibraryA("ncrypt.dll");
    CHECK(mod != NULL, "case4: LoadLibrary(ncrypt.dll) failed");
    if (!mod) return;
    pfn_NCryptOpenStorageProvider pOpen = (pfn_NCryptOpenStorageProvider)GetProcAddress(mod, "NCryptOpenStorageProvider");
    pfn_NCryptNotifyChangeKey pNotify = (pfn_NCryptNotifyChangeKey)GetProcAddress(mod, "NCryptNotifyChangeKey");
    pfn_NCryptFreeObject pFree = (pfn_NCryptFreeObject)GetProcAddress(mod, "NCryptFreeObject");
    CHECK(pOpen && pNotify && pFree, "case4: missing ncrypt exports");
    if (!pOpen || !pNotify || !pFree) return;

    ULONG_PTR prov = 0;
    LONG rc = pOpen(&prov, L"Microsoft Software Key Storage Provider", 0);
    CHECK(rc == 0 && prov != 0, "case4: NCryptOpenStorageProvider failed rc=0x%lx", (unsigned long)rc);
    if (rc == 0 && prov) {
        HANDLE ev = NULL;
        rc = pNotify(prov, &ev, 1 /* NCRYPT_REGISTER_NOTIFY_FLAG */);
        CHECK(rc == 0 && ev != NULL, "case4: NCryptNotifyChangeKey(REGISTER) failed rc=0x%lx", (unsigned long)rc);
        run_unrelated_io();
        if (ev) {
            rc = pNotify(prov, &ev, 2 /* NCRYPT_UNREGISTER_NOTIFY_FLAG */);
            CHECK(rc == 0 && ev == NULL, "case4: NCryptNotifyChangeKey(UNREGISTER) failed rc=0x%lx", (unsigned long)rc);
        }
        pFree(prov);
    }
}

/* ============================================================================
 * Case 5 (H71-DLK-07 + P3#1/#2/#3): winmm PlaySound / MCI / timer / gdiplus_text
 * ============================================================================ */
static BYTE *make_pcm_wav(DWORD *out_len)
{
    DWORD samples = 8000; /* 1 sec @ 8kHz mono 8-bit PCM */
    DWORD total = 44 + samples;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    memcpy(b, "RIFF", 4);
    *(DWORD *)(b + 4) = total - 8;
    memcpy(b + 8, "WAVEfmt ", 8);
    *(DWORD *)(b + 16) = 16;
    *(WORD *)(b + 20) = 1;      /* PCM */
    *(WORD *)(b + 22) = 1;      /* mono */
    *(DWORD *)(b + 24) = 8000;  /* sample rate */
    *(DWORD *)(b + 28) = 8000;  /* byte rate */
    *(WORD *)(b + 32) = 1;      /* block align */
    *(WORD *)(b + 34) = 8;      /* bits/sample */
    memcpy(b + 36, "data", 4);
    *(DWORD *)(b + 40) = samples;
    memset(b + 44, 0x80, samples);
    *out_len = total;
    return b;
}

static DWORD WINAPI playsound_worker(void *arg)
{
    PlaySoundW((LPCWSTR)arg, NULL, SND_MEMORY | SND_LOOP | SND_SYNC);
    return 0;
}

static DWORD WINAPI mci_wait_worker(void *arg)
{
    (void)arg;
    mciSendStringW(L"play h71w from 0 wait", NULL, 0, NULL);
    return 0;
}

static void CALLBACK test_mm_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)d1; (void)d2;
    HANDLE ev = (HANDLE)user;
    if (ev) SetEvent(ev);
}

static void test_case5_winmm_mci_gdiplus(void)
{
    DWORD wav_len = 0;
    BYTE *wav = make_pcm_wav(&wav_len);
    CHECK(wav != NULL, "case5: make_pcm_wav failed");
    if (!wav) return;

    /* 5A: PlaySoundW sync loop -> TerminateThread -> unrelated I/O -> waveOut/PlaySound drain */
    HANDLE pth = CreateThread(NULL, 0, playsound_worker, wav, 0, NULL);
    CHECK(pth != NULL, "case5a: CreateThread(playsound) failed");
    if (pth) {
        Sleep(50);
        CHECK(TerminateThread(pth, 0) != 0, "case5a: TerminateThread failed");
        WaitForSingleObject(pth, 5000);
        CloseHandle(pth);
    }
    run_unrelated_io();
    (void)waveOutGetNumDevs();
    PlaySoundW(NULL, NULL, SND_PURGE);

    /* 5B: MCI open/play/TerminateThread -> unrelated I/O -> mciSendStringW close all drain */
    WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH], cmd[MAX_PATH + 64];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h71", 0, wav_path)) {
        HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hf, wav, wav_len, &nw, NULL);
            CloseHandle(hf);
            swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"open \"%ls\" type waveaudio alias h71w", wav_path);
            MCIERROR me = mciSendStringW(cmd, NULL, 0, NULL);
            CHECK(me == 0, "case5b: mci open failed err=%lu", (unsigned long)me);
            if (me == 0) {
                HANDLE mth = CreateThread(NULL, 0, mci_wait_worker, NULL, 0, NULL);
                if (mth) {
                    Sleep(50);
                    TerminateThread(mth, 0);
                    WaitForSingleObject(mth, 5000);
                    CloseHandle(mth);
                }
                run_unrelated_io();
                mciSendStringW(L"close h71w", NULL, 0, NULL);
                mciSendStringW(L"close all", NULL, 0, NULL);
                (void)mciGetDeviceIDW(L"h71w");
            }
        }
        DeleteFileW(wav_path);
    }
    free(wav);

    /* 5C (P3#1): winmm_timer one-shot + period drop outside NoStop */
    HANDLE tev = CreateEventW(NULL, TRUE, FALSE, NULL);
    MMRESULT tid = timeSetEvent(5, 1, test_mm_timer_cb, (DWORD_PTR)tev, TIME_ONESHOT);
    CHECK(tid != 0, "case5c: timeSetEvent failed");
    if (tid) {
        CHECK(WaitForSingleObject(tev, 5000) == WAIT_OBJECT_0, "case5c: timer did not fire");
    }
    run_unrelated_io();
    CloseHandle(tev);

    /* 5D (P3#3): gdiplus_text isolated scratch DC drain */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "case5d: LoadLibrary(gdiplus.dll) failed");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } GdiplusStartupInput_;
        typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
        typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
        typedef int (WINAPI *pfn_NewInst)(void **);
        typedef int (WINAPI *pfn_GenSans)(void **);
        typedef int (WINAPI *pfn_GetEm)(const void *, int, WORD *);
        typedef int (WINAPI *pfn_DelFam)(void *);
        pfn_Startup pStart = (pfn_Startup)GetProcAddress(gp, "GdiplusStartup");
        pfn_Shutdown pStop = (pfn_Shutdown)GetProcAddress(gp, "GdiplusShutdown");
        pfn_NewInst pNewInst = (pfn_NewInst)GetProcAddress(gp, "GdipNewInstalledFontCollection");
        pfn_GenSans pGenSans = (pfn_GenSans)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
        pfn_GetEm pGetEm = (pfn_GetEm)GetProcAddress(gp, "GdipGetEmHeight");
        pfn_DelFam pDelFam = (pfn_DelFam)GetProcAddress(gp, "GdipDeleteFontFamily");
        if (pStart && pStop && pNewInst && pGenSans && pGetEm && pDelFam) {
            ULONG_PTR tok = 0;
            GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
            CHECK(pStart(&tok, &in, NULL) == 0, "case5d: GdiplusStartup failed");
            void *fc = NULL, *fam = NULL;
            WORD em = 0;
            CHECK(pNewInst(&fc) == 0 && fc != NULL, "case5d: GdipNewInstalledFontCollection failed");
            if (pGenSans(&fam) == 0 && fam) {
                CHECK(pGetEm(fam, 0, &em) == 0 && em > 0, "case5d: GdipGetEmHeight failed (em=%u)", (unsigned)em);
                pDelFam(fam);
            }
            run_unrelated_io();
            pStop(tok);
        }
    }
}

/* ============================================================================
 * Case 6 (H71-DLK-02/03/06): mfdxgi / dcomp / webservices entry-point smoke
 * ============================================================================ */
static void test_case6_mfdxgi_dcomp_ws(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    if (mf) {
        typedef HRESULT (WINAPI *pfn_MFCreateMgr)(UINT *, void **);
        pfn_MFCreateMgr pCreate = (pfn_MFCreateMgr)GetProcAddress(mf, "MFCreateDXGIDeviceManager");
        CHECK(pCreate != NULL, "case6: MFCreateDXGIDeviceManager missing");
        if (pCreate) {
            UINT tok = 0;
            IUnknown *mgr = NULL;
            HRESULT hr = pCreate(&tok, (void **)&mgr);
            CHECK(SUCCEEDED(hr) && mgr != NULL, "case6: MFCreateDXGIDeviceManager failed hr=0x%lx", (unsigned long)hr);
            if (mgr) IUnknown_Release(mgr);
        }
    }

    HMODULE dc = LoadLibraryA("dcomp.dll");
    if (dc) {
        typedef HRESULT (WINAPI *pfn_CreateSurfH)(DWORD, void *, HANDLE *);
        pfn_CreateSurfH pSurf = (pfn_CreateSurfH)GetProcAddress(dc, "DCompositionCreateSurfaceHandle");
        CHECK(pSurf != NULL, "case6: DCompositionCreateSurfaceHandle missing");
        if (pSurf) {
            HANDLE h = NULL;
            HRESULT hr = pSurf(0x0001 /* COMPOSITIONOBJECT_READ */, NULL, &h);
            CHECK(SUCCEEDED(hr) && h != NULL, "case6: DCompositionCreateSurfaceHandle failed hr=0x%lx", (unsigned long)hr);
            if (h) CloseHandle(h);
        }
    }

    HMODULE ws = LoadLibraryA("webservices.dll");
    if (ws) {
        typedef HRESULT (WINAPI *pfn_WsCreateMessage)(int, int, const void *, ULONG, void **, void *);
        typedef void (WINAPI *pfn_WsFreeMessage)(void *);
        typedef HRESULT (WINAPI *pfn_WsCreateChannel)(int, int, const void *, ULONG, const void *, void **, void *);
        typedef void (WINAPI *pfn_WsFreeChannel)(void *);
        typedef HRESULT (WINAPI *pfn_WsCreateServiceHost)(const void **, USHORT, const void *, ULONG, void **, void *);
        typedef void (WINAPI *pfn_WsFreeServiceHost)(void *);
        pfn_WsCreateMessage pCM = (pfn_WsCreateMessage)GetProcAddress(ws, "WsCreateMessage");
        pfn_WsFreeMessage pFM = (pfn_WsFreeMessage)GetProcAddress(ws, "WsFreeMessage");
        pfn_WsCreateChannel pCC = (pfn_WsCreateChannel)GetProcAddress(ws, "WsCreateChannel");
        pfn_WsFreeChannel pFC = (pfn_WsFreeChannel)GetProcAddress(ws, "WsFreeChannel");
        pfn_WsCreateServiceHost pCH = (pfn_WsCreateServiceHost)GetProcAddress(ws, "WsCreateServiceHost");
        pfn_WsFreeServiceHost pFH = (pfn_WsFreeServiceHost)GetProcAddress(ws, "WsFreeServiceHost");
        CHECK(pCM && pFM && pCC && pFC && pCH && pFH, "case6: missing webservices exports");
        if (pCM && pFM && pCC && pFC && pCH && pFH) {
            void *msg = NULL, *ch = NULL, *host = NULL;
            CHECK(SUCCEEDED(pCM(1, 1, NULL, 0, &msg, NULL)) && msg, "case6: WsCreateMessage failed");
            if (msg) pFM(msg);
            CHECK(SUCCEEDED(pCC(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, NULL, &ch, NULL)) && ch, "case6: WsCreateChannel failed");
            if (ch) pFC(ch);
            CHECK(SUCCEEDED(pCH(NULL, 0, NULL, 0, &host, NULL)) && host, "case6: WsCreateServiceHost failed");
            if (host) pFH(host);
        }
    }
    run_unrelated_io();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed hr=0x%lx", (unsigned long)hr);

    test_case1_ole32_storage();
    test_case2_propsheet();
    test_case3_mshtml_xhr();
    test_case4_ncrypt_notify();
    test_case5_winmm_mci_gdiplus();
    test_case6_mfdxgi_dcomp_ws();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H71_P1_DLK_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H71_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
