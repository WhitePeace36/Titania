/*
 * Hunt-15 Sibling Cleanup C regression tests:
 *   H15N-11      (src/debugapi.cpp):     NtWaitForDebugEvent post-block raw memcpy into state
 *   SIB-H15P6-6  (src/comm.cpp):         comm.cpp::submit post-wait raw *out write (success & abort)
 *   SIB-H15P6-20 (src/snmp_net_ext.cpp): tt_wsd::com_ptr_readable missing tt_code_callable & non-null slot checks
 *   SIB-H15P5-4  (src/mfengine.cpp):     Engine::SetSourceElements missing unwind-safe SelfPin -> re-entrant UAF
 *   SIB-H15P5-15 (src/mfplay.cpp):       MediaItem constructor guest AddRef/AppCall SEH unwind leaks
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE015C144u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H15N-11 (src/debugapi.cpp): NtWaitForDebugEvent post-block fault-safe state write
 * ========================================================================= */
typedef struct DbgWaitCtx {
    HANDLE dbg;
    HANDLE ready_ev;
    void *state_buf;
    NTSTATUS status;
} DbgWaitCtx;

static DWORD WINAPI dbg_wait_thread(void *arg)
{
    DbgWaitCtx *c = (DbgWaitCtx *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pfn_wait)(HANDLE, BOOLEAN, LARGE_INTEGER *, void *);
    pfn_wait pNtWait = (pfn_wait)(void *)GetProcAddress(nt, "NtWaitForDebugEvent");
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL; /* 3s relative */
    SetEvent(c->ready_ev);
    c->status = pNtWait(c->dbg, FALSE, &to, c->state_buf);
    return 0;
}

static void test_h15n11_debugapi_postblock(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pfn_create)(HANDLE *, DWORD, void *, ULONG);
    typedef NTSTATUS (WINAPI *pfn_attach)(HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *pfn_wait)(HANDLE, BOOLEAN, LARGE_INTEGER *, void *);
    pfn_create pNtCreate = (pfn_create)(void *)GetProcAddress(nt, "NtCreateDebugObject");
    pfn_attach pNtAttach = (pfn_attach)(void *)GetProcAddress(nt, "NtDebugActiveProcess");
    pfn_wait pNtWait = (pfn_wait)(void *)GetProcAddress(nt, "NtWaitForDebugEvent");
    CHECK(pNtCreate && pNtAttach && pNtWait, "H15N-11 ntdll debug exports missing");
    if (!pNtCreate || !pNtAttach || !pNtWait) return;

    HANDLE dbg = NULL;
    NTSTATUS st = pNtCreate(&dbg, 0x001F000Fu /* DEBUG_ALL_ACCESS */, NULL, 1 /* DEBUG_KILL_ON_CLOSE */);
    CHECK(st == 0 && dbg != NULL, "H15N-11 NtCreateDebugObject st=0x%08lx", (unsigned long)st);
    if (st != 0 || !dbg) return;

    void *state = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(state != NULL, "H15N-11 VirtualAlloc");
    if (!state) { CloseHandle(dbg); return; }

    DbgWaitCtx ctx;
    ctx.dbg = dbg;
    ctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.state_buf = state;
    ctx.status = 0x7FFFFFFF;

    HANDLE th = CreateThread(NULL, 0, dbg_wait_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "H15N-11 CreateThread");
    if (th) {
        WaitForSingleObject(ctx.ready_ev, 2000);
        Sleep(60); /* let waiter pass upfront tt_probe_write_range and block in wait_dbg_obj */

        DWORD old_prot = 0;
        CHECK(VirtualProtect(state, 4096, PAGE_NOACCESS, &old_prot), "H15N-11 VirtualProtect NOACCESS");

        WCHAR exe[MAX_PATH];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        WCHAR cmd[MAX_PATH + 32];
        wsprintfW(cmd, L"\"%ls\" --dbg-child", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "H15N-11 CreateProcessW gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            NTSTATUS ast = pNtAttach(pi.hProcess, dbg);
            CHECK(ast == 0, "H15N-11 NtDebugActiveProcess st=0x%08lx", (unsigned long)ast);
            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "H15N-11 waiter thread did not finish wr=%lu", (unsigned long)wr);
            CHECK(ctx.status == (NTSTATUS)0xC0000005u,
                  "H15N-11 NtWaitForDebugEvent expected STATUS_ACCESS_VIOLATION, got 0x%08lx",
                  (unsigned long)ctx.status);
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            CloseHandle(dbg);
            dbg = NULL;
            WaitForSingleObject(th, 3000);
        }
        CloseHandle(th);
    }

    CloseHandle(ctx.ready_ev);
    VirtualFree(state, 0, MEM_RELEASE);
    if (dbg) CloseHandle(dbg);
}

/* =========================================================================
 * 2. SIB-H15P6-6 (src/comm.cpp): sync submit() post-wait fault-safe *out write
 * ========================================================================= */
typedef struct CommReadCtx {
    HANDLE h;
    HANDLE ready_ev;
    DWORD *out_n;
    BOOL ok;
    DWORD gle;
    char buf[16];
} CommReadCtx;

static DWORD WINAPI comm_read_thread(void *arg)
{
    CommReadCtx *c = (CommReadCtx *)arg;
    SetEvent(c->ready_ev);
    SetLastError(0);
    c->ok = ReadFile(c->h, c->buf, 4, c->out_n, NULL);
    c->gle = GetLastError();
    return 0;
}

static void test_sib_h15p6_6_comm_postwait(void)
{
    HANDLE h = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "SIB-H15P6-6 CreateFileA(COM7) gle=%lu", (unsigned long)GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    COMMTIMEOUTS to = { 0, 0, 3000, 0, 3000 };
    CHECK(SetCommTimeouts(h, &to), "SIB-H15P6-6 SetCommTimeouts");
    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

    DWORD *out_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "SIB-H15P6-6 VirtualAlloc");
    if (!out_page) { CloseHandle(h); return; }

    /* Sub-case A: wake on data arrival (st == 0) with out_page changed to PAGE_NOACCESS */
    {
        CommReadCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.h = h;
        ctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.out_n = out_page;

        HANDLE th = CreateThread(NULL, 0, comm_read_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "SIB-H15P6-6 CreateThread A");
        if (th) {
            WaitForSingleObject(ctx.ready_ev, 2000);
            Sleep(60); /* let ReadFile enter comm.cpp::submit pthread_cond_wait */

            DWORD old_prot = 0;
            CHECK(VirtualProtect(out_page, 4096, PAGE_NOACCESS, &old_prot), "SIB-H15P6-6 VirtualProtect A");

            DWORD wn = 0;
            CHECK(WriteFile(h, "ABCD", 4, &wn, NULL) && wn == 4, "SIB-H15P6-6 WriteFile loopback");

            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "SIB-H15P6-6 thread A timeout");
            CHECK(!ctx.ok && ctx.gle == ERROR_NOACCESS,
                  "SIB-H15P6-6 A expected FALSE + ERROR_NOACCESS, got ok=%d gle=%lu",
                  (int)ctx.ok, (unsigned long)ctx.gle);
            CloseHandle(th);
        }
        CloseHandle(ctx.ready_ev);
    }

    /* Sub-case B: wake on PURGE_RXABORT (st >= 0xC0000000) with out_page changed to PAGE_NOACCESS */
    {
        DWORD old_prot = 0;
        CHECK(VirtualProtect(out_page, 4096, PAGE_READWRITE, &old_prot), "SIB-H15P6-6 restore RW");
        PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

        CommReadCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.h = h;
        ctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.out_n = out_page;

        HANDLE th = CreateThread(NULL, 0, comm_read_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "SIB-H15P6-6 CreateThread B");
        if (th) {
            WaitForSingleObject(ctx.ready_ev, 2000);
            Sleep(60);

            CHECK(VirtualProtect(out_page, 4096, PAGE_NOACCESS, &old_prot), "SIB-H15P6-6 VirtualProtect B");
            CHECK(PurgeComm(h, PURGE_RXABORT), "SIB-H15P6-6 PurgeComm(PURGE_RXABORT)");

            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "SIB-H15P6-6 thread B timeout");
            CHECK(!ctx.ok && ctx.gle == ERROR_NOACCESS,
                  "SIB-H15P6-6 B expected FALSE + ERROR_NOACCESS, got ok=%d gle=%lu",
                  (int)ctx.ok, (unsigned long)ctx.gle);
            CloseHandle(th);
        }
        CloseHandle(ctx.ready_ev);
    }

    /* Sub-case C: normal writable out_page still succeeds */
    {
        DWORD old_prot = 0;
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &old_prot);
        PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);
        DWORD wn = 0;
        char rb[8] = {0};
        CHECK(WriteFile(h, "WXYZ", 4, &wn, NULL) && wn == 4, "SIB-H15P6-6 normal WriteFile");
        *out_page = 0;
        CHECK(ReadFile(h, rb, 4, out_page, NULL) && *out_page == 4 && memcmp(rb, "WXYZ", 4) == 0,
              "SIB-H15P6-6 normal ReadFile n=%lu", (unsigned long)*out_page);
    }

    VirtualFree(out_page, 0, MEM_RELEASE);
    CloseHandle(h);
}

/* =========================================================================
 * 3. SIB-H15P6-20 (src/snmp_net_ext.cpp): tt_wsd::com_ptr_readable NX / NULL vtbl slots
 * ========================================================================= */
typedef struct FakeWsdUdpParamsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLocalAddress)(void *, void **);
    HRESULT (WINAPI *SetLocalAddress)(void *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(void *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(void *, void *);
} FakeWsdUdpParamsVtbl;

typedef struct FakeWsdUdpParams {
    FakeWsdUdpParamsVtbl *lpVtbl;
} FakeWsdUdpParams;

static void test_sib_h15p6_20_wsd_com_probe(void)
{
    HMODULE hwsd = LoadLibraryA("wsdapi.dll");
    HMODULE hqry = LoadLibraryA("query.dll");
    CHECK(hwsd != NULL, "SIB-H15P6-20 LoadLibraryA(wsdapi.dll)");
    CHECK(hqry != NULL, "SIB-H15P6-20 LoadLibraryA(query.dll)");
    if (!hwsd) return;

    typedef HRESULT (WINAPI *pfn_create_disc)(void *, void **);
    typedef HRESULT (WINAPI *pfn_create_udp)(void **);
    typedef HRESULT (WINAPI *pfn_bind_iflt)(void *, void *, void **);
    pfn_create_disc pProv = (pfn_create_disc)(void *)GetProcAddress(hwsd, "WSDCreateDiscoveryProvider");
    pfn_create_disc pPub = (pfn_create_disc)(void *)GetProcAddress(hwsd, "WSDCreateDiscoveryPublisher");
    pfn_create_udp pUdp = (pfn_create_udp)(void *)GetProcAddress(hwsd, "WSDCreateUdpMessageParameters");
    pfn_bind_iflt pBindStg = hqry ? (pfn_bind_iflt)(void *)GetProcAddress(hqry, "BindIFilterFromStorage") : NULL;
    pfn_bind_iflt pBindStm = hqry ? (pfn_bind_iflt)(void *)GetProcAddress(hqry, "BindIFilterFromStream") : NULL;
    CHECK(pProv && pPub && pUdp, "SIB-H15P6-20 wsdapi exports");
    if (!pProv || !pPub || !pUdp) return;

    /* Readable, non-executable page (DEP/NX) filled with RET bytes */
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "SIB-H15P6-20 VirtualAlloc NX");
    if (!nx) return;
    memset(nx, 0xC3, 64);

    void *nx_vtbl[4] = { nx, nx, nx, nx };
    void *nx_obj = &nx_vtbl;

    void *null_vtbl[4] = { nx, NULL, nx, NULL };
    void *null_obj = &null_vtbl;

    void *out = (void *)(uintptr_t)0x1;
    HRESULT hr = pProv(&nx_obj, &out);
    CHECK(hr == E_INVALIDARG && out == NULL,
          "SIB-H15P6-20 WSDCreateDiscoveryProvider(NX) hr=0x%08lx", (unsigned long)hr);

    out = (void *)(uintptr_t)0x1;
    hr = pPub(&nx_obj, &out);
    CHECK(hr == E_INVALIDARG && out == NULL,
          "SIB-H15P6-20 WSDCreateDiscoveryPublisher(NX) hr=0x%08lx", (unsigned long)hr);

    out = (void *)(uintptr_t)0x1;
    hr = pProv(&null_obj, &out);
    CHECK(hr == E_INVALIDARG && out == NULL,
          "SIB-H15P6-20 WSDCreateDiscoveryProvider(NULL slot) hr=0x%08lx", (unsigned long)hr);

    FakeWsdUdpParams *udp = NULL;
    hr = pUdp((void **)&udp);
    CHECK(SUCCEEDED(hr) && udp != NULL, "SIB-H15P6-20 WSDCreateUdpMessageParameters hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && udp) {
        hr = udp->lpVtbl->SetLocalAddress(udp, &nx_obj);
        CHECK(hr == E_INVALIDARG, "SIB-H15P6-20 SetLocalAddress(NX) hr=0x%08lx", (unsigned long)hr);
        hr = udp->lpVtbl->SetRemoteAddress(udp, &null_obj);
        CHECK(hr == E_INVALIDARG, "SIB-H15P6-20 SetRemoteAddress(NULL slot) hr=0x%08lx", (unsigned long)hr);
        udp->lpVtbl->Release(udp);
    }

    if (pBindStg && pBindStm) {
        out = (void *)(uintptr_t)0x1;
        hr = pBindStg(&nx_obj, NULL, &out);
        CHECK(hr == E_INVALIDARG && out == NULL,
              "SIB-H15P6-20 BindIFilterFromStorage(NX) hr=0x%08lx", (unsigned long)hr);
        out = (void *)(uintptr_t)0x1;
        hr = pBindStm(&null_obj, NULL, &out);
        CHECK(hr == E_INVALIDARG && out == NULL,
              "SIB-H15P6-20 BindIFilterFromStream(NULL slot) hr=0x%08lx", (unsigned long)hr);
    }

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. SIB-H15P5-4 (src/mfengine.cpp): Engine::SetSourceElements SelfPin re-entrant Release UAF
 * ========================================================================= */
typedef struct EngNotify {
    IMFMediaEngineNotify iface;
    LONG refs;
} EngNotify;

static HRESULT WINAPI en_qi(IMFMediaEngineNotify *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((EngNotify *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IMFMediaEngineNotify *T) { return (ULONG)InterlockedIncrement(&((EngNotify *)T)->refs); }
static ULONG WINAPI en_release(IMFMediaEngineNotify *T) { return (ULONG)InterlockedDecrement(&((EngNotify *)T)->refs); }
static HRESULT WINAPI en_event(IMFMediaEngineNotify *T, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)T; (void)ev; (void)p1; (void)p2;
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_en_vtbl = { en_qi, en_addref, en_release, en_event };

typedef struct EvilSrcElems {
    IMFMediaEngineSrcElements iface;
    LONG refs;
    IMFMediaEngine *engine;
    int mode; /* 0 = release in GetLength & return 0; 1 = release in GetURL & return url; 2 = release in GetLength & raise SEH */
} EvilSrcElems;

static HRESULT WINAPI es_qi(IMFMediaEngineSrcElements *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEngineSrcElements)) {
        InterlockedIncrement(&((EvilSrcElems *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI es_addref(IMFMediaEngineSrcElements *T) { return (ULONG)InterlockedIncrement(&((EvilSrcElems *)T)->refs); }
static ULONG WINAPI es_release(IMFMediaEngineSrcElements *T) { return (ULONG)InterlockedDecrement(&((EvilSrcElems *)T)->refs); }
static DWORD WINAPI es_getlen(IMFMediaEngineSrcElements *T)
{
    EvilSrcElems *s = (EvilSrcElems *)T;
    if ((s->mode == 0 || s->mode == 2) && s->engine) {
        IMFMediaEngine *e = s->engine;
        s->engine = NULL;
        IMFMediaEngine_Shutdown(e);
        IMFMediaEngine_Release(e);
        /* Churn heap to surface UAF immediately if Engine was freed */
        void *tmp = malloc(4096);
        if (tmp) { memset(tmp, 0xA5, 4096); free(tmp); }
        if (s->mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        return 0;
    }
    return 1;
}
static HRESULT WINAPI es_geturl(IMFMediaEngineSrcElements *T, DWORD i, BSTR *url)
{
    EvilSrcElems *s = (EvilSrcElems *)T;
    (void)i;
    if (s->mode == 1 && s->engine) {
        IMFMediaEngine *e = s->engine;
        s->engine = NULL;
        IMFMediaEngine_Shutdown(e);
        IMFMediaEngine_Release(e);
    }
    *url = SysAllocString(L"nonexistent.mp4");
    return *url ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI es_gettype(IMFMediaEngineSrcElements *T, DWORD i, BSTR *type)
{
    (void)T; (void)i;
    *type = SysAllocString(L"video/mp4");
    return *type ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI es_getmedia(IMFMediaEngineSrcElements *T, DWORD i, BSTR *media)
{
    (void)T; (void)i; *media = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI es_add(IMFMediaEngineSrcElements *T, BSTR u, BSTR t, BSTR m)
{
    (void)T; (void)u; (void)t; (void)m; return E_NOTIMPL;
}
static HRESULT WINAPI es_removeall(IMFMediaEngineSrcElements *T) { (void)T; return S_OK; }

static IMFMediaEngineSrcElementsVtbl g_es_vtbl = {
    es_qi, es_addref, es_release, es_getlen, es_geturl, es_gettype, es_getmedia, es_add, es_removeall
};

static IMFMediaEngine *create_media_engine(IMFMediaEngineClassFactory *fac, EngNotify *notify)
{
    IMFAttributes *attrs = NULL;
    if (FAILED(MFCreateAttributes(&attrs, 2)) || !attrs) return NULL;
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify->iface);
    IMFMediaEngine *eng = NULL;
    HRESULT hr = IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng);
    IMFAttributes_Release(attrs);
    return SUCCEEDED(hr) ? eng : NULL;
}

static void test_sib_h15p5_4_mfengine_selfpin(void)
{
    IMFMediaEngineClassFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "SIB-H15P5-4 CoCreateInstance(MFMediaEngineClassFactory) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    EngNotify notify = { { &g_en_vtbl }, 1 };

    /* Mode 0: GetLength() releases last COM ref and returns 0 -> must not UAF and must return MF_E_SHUTDOWN */
    for (int iter = 0; iter < 4; iter++) {
        IMFMediaEngine *eng = create_media_engine(fac, &notify);
        CHECK(eng != NULL, "SIB-H15P5-4 create_media_engine mode0 iter=%d", iter);
        if (!eng) break;
        EvilSrcElems elems = { { &g_es_vtbl }, 1, eng, 0 };
        hr = IMFMediaEngine_SetSourceElements(eng, &elems.iface);
        CHECK(hr == MF_E_SHUTDOWN,
              "SIB-H15P5-4 mode0 iter=%d expected MF_E_SHUTDOWN, got 0x%08lx", iter, (unsigned long)hr);
    }

    /* Mode 1: GetURL() releases last COM ref and returns playable URL -> SetSource returns MF_E_SHUTDOWN safely */
    {
        IMFMediaEngine *eng = create_media_engine(fac, &notify);
        CHECK(eng != NULL, "SIB-H15P5-4 create_media_engine mode1");
        if (eng) {
            EvilSrcElems elems = { { &g_es_vtbl }, 1, eng, 1 };
            hr = IMFMediaEngine_SetSourceElements(eng, &elems.iface);
            CHECK(hr == MF_E_SHUTDOWN,
                  "SIB-H15P5-4 mode1 expected MF_E_SHUTDOWN, got 0x%08lx", (unsigned long)hr);
        }
    }

    /* Mode 2: GetLength() releases last COM ref AND unwinds via SEH -> UnwindUndo drops pin cleanly */
    {
        IMFMediaEngine *eng = create_media_engine(fac, &notify);
        CHECK(eng != NULL, "SIB-H15P5-4 create_media_engine mode2");
        if (eng) {
            EvilSrcElems elems = { { &g_es_vtbl }, 1, eng, 2 };
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0) {
                IMFMediaEngine_SetSourceElements(eng, &elems.iface);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "SIB-H15P5-4 mode2 expected SEH caught=1, got %ld", (long)g_seh_caught);
        }
    }

    IMFMediaEngineClassFactory_Release(fac);
}

/* =========================================================================
 * 5. SIB-H15P5-15 (src/mfplay.cpp): MediaItem ctor SEH unwind ref/heap leak
 * ========================================================================= */
typedef struct FakePD {
    IMFPresentationDescriptor iface;
    LONG refs;
    int throw_on_addref_n; /* if > 0, throw on Nth AddRef */
    LONG addref_calls;
    int throw_on_getcount;
} FakePD;

static HRESULT WINAPI fpd_qi(IMFPresentationDescriptor *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFPresentationDescriptor)) {
        InterlockedIncrement(&((FakePD *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fpd_addref(IMFPresentationDescriptor *T)
{
    FakePD *p = (FakePD *)T;
    LONG call = InterlockedIncrement(&p->addref_calls);
    if (p->throw_on_addref_n > 0 && call == p->throw_on_addref_n)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG WINAPI fpd_release(IMFPresentationDescriptor *T) { return (ULONG)InterlockedDecrement(&((FakePD *)T)->refs); }
static HRESULT WINAPI fpd_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI fpd_getuint64(IMFPresentationDescriptor *T, REFGUID k, UINT64 *v)
{
    (void)T; (void)k;
    if (v) *v = 10000000ULL;
    return S_OK;
}
static HRESULT WINAPI fpd_getcount(IMFPresentationDescriptor *T, DWORD *n)
{
    FakePD *p = (FakePD *)T;
    if (p->throw_on_getcount) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (n) *n = 0;
    return S_OK;
}

static IMFPresentationDescriptorVtbl g_fpd_vtbl;

typedef struct FakeSrc {
    IMFMediaSource iface;
    LONG refs;
    FakePD *pd;
    int throw_on_getcaps;
    int shutdown_called;
} FakeSrc;

static HRESULT WINAPI fsrc_qi(IMFMediaSource *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((FakeSrc *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsrc_addref(IMFMediaSource *T) { return (ULONG)InterlockedIncrement(&((FakeSrc *)T)->refs); }
static ULONG WINAPI fsrc_release(IMFMediaSource *T) { return (ULONG)InterlockedDecrement(&((FakeSrc *)T)->refs); }
static HRESULT WINAPI fsrc_getcaps(IMFMediaSource *T, DWORD *caps)
{
    FakeSrc *s = (FakeSrc *)T;
    if (s->throw_on_getcaps) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (caps) *caps = 0;
    return S_OK;
}
static HRESULT WINAPI fsrc_createpd(IMFMediaSource *T, IMFPresentationDescriptor **pp)
{
    FakeSrc *s = (FakeSrc *)T;
    InterlockedIncrement(&s->pd->refs);
    *pp = &s->pd->iface;
    return S_OK;
}
static HRESULT WINAPI fsrc_shutdown(IMFMediaSource *T)
{
    ((FakeSrc *)T)->shutdown_called++;
    return S_OK;
}

static IMFMediaSourceVtbl g_fsrc_vtbl;

static void init_fake_mf_vtbls(void)
{
    void **pv = (void **)&g_fpd_vtbl;
    size_t pn = sizeof(g_fpd_vtbl) / sizeof(void *);
    for (size_t i = 0; i < pn; i++) pv[i] = (void *)fpd_notimpl;
    g_fpd_vtbl.QueryInterface = fpd_qi;
    g_fpd_vtbl.AddRef = fpd_addref;
    g_fpd_vtbl.Release = fpd_release;
    g_fpd_vtbl.GetUINT64 = fpd_getuint64;
    g_fpd_vtbl.GetStreamDescriptorCount = fpd_getcount;

    void **sv = (void **)&g_fsrc_vtbl;
    size_t sn = sizeof(g_fsrc_vtbl) / sizeof(void *);
    for (size_t i = 0; i < sn; i++) sv[i] = (void *)fpd_notimpl;
    g_fsrc_vtbl.QueryInterface = fsrc_qi;
    g_fsrc_vtbl.AddRef = fsrc_addref;
    g_fsrc_vtbl.Release = fsrc_release;
    g_fsrc_vtbl.GetCharacteristics = fsrc_getcaps;
    g_fsrc_vtbl.CreatePresentationDescriptor = fsrc_createpd;
    g_fsrc_vtbl.Shutdown = fsrc_shutdown;
}

typedef struct ThrowMfpCb {
    IMFPMediaPlayerCallback iface;
    LONG refs;
    int throw_on_addref;
} ThrowMfpCb;

static HRESULT WINAPI tmfp_qi(IMFPMediaPlayerCallback *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFPMediaPlayerCallback)) {
        InterlockedIncrement(&((ThrowMfpCb *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tmfp_addref(IMFPMediaPlayerCallback *T)
{
    ThrowMfpCb *c = (ThrowMfpCb *)T;
    if (c->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI tmfp_release(IMFPMediaPlayerCallback *T) { return (ULONG)InterlockedDecrement(&((ThrowMfpCb *)T)->refs); }
static void WINAPI tmfp_event(IMFPMediaPlayerCallback *T, MFP_EVENT_HEADER *hdr) { (void)T; (void)hdr; }
static IMFPMediaPlayerCallbackVtbl g_tmfp_vtbl = { tmfp_qi, tmfp_addref, tmfp_release, tmfp_event };

static void test_sib_h15p5_15_mfplay_ctor_seh(void)
{
    init_fake_mf_vtbls();
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "SIB-H15P5-15 LoadLibraryA(mfplay.dll)");
    if (!hmfp) return;
    typedef HRESULT (WINAPI *pfn_create_player)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    pfn_create_player pCreate = (pfn_create_player)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "SIB-H15P5-15 GetProcAddress(MFPCreateMediaPlayer)");
    if (!pCreate) return;

    /* Sub-case D (R1 review): guest pCallback->AddRef() SEH unwind in MFPCreateMediaPlayer */
    {
        ThrowMfpCb cb = { { &g_tmfp_vtbl }, 1, 1 };
        IMFPMediaPlayer *p2 = NULL;
        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        if (setjmp(g_seh_jmp) == 0) {
            pCreate(NULL, FALSE, 0, &cb.iface, NULL, &p2);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1 && p2 == NULL && cb.refs == 1,
              "SIB-H15P5-15 D pCallback->AddRef SEH: caught=%ld p2=%p refs=%ld",
              (long)g_seh_caught, (void *)p2, (long)cb.refs);

        /* Normal callback creation + shutdown releases callback cleanly */
        cb.throw_on_addref = 0;
        HRESULT hr2 = pCreate(NULL, FALSE, 0, &cb.iface, NULL, &p2);
        CHECK(SUCCEEDED(hr2) && p2 != NULL && cb.refs == 2,
              "SIB-H15P5-15 D normal create hr=0x%08lx refs=%ld", (unsigned long)hr2, (long)cb.refs);
        if (p2) {
            IMFPMediaPlayer_Shutdown(p2);
            IMFPMediaPlayer_Release(p2);
        }
        CHECK(cb.refs == 1, "SIB-H15P5-15 D post-Release cb.refs=%ld", (long)cb.refs);
    }

    IMFPMediaPlayer *player = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, NULL, NULL, &player);
    CHECK(SUCCEEDED(hr) && player != NULL, "SIB-H15P5-15 MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !player) return;

    /* Sub-case A: SEH unwind during pd->GetStreamDescriptorCount (after orig_obj/src/pd all retained) */
    {
        FakePD pd = { { &g_fpd_vtbl }, 1, 0, 0, 1 };
        FakeSrc src = { { &g_fsrc_vtbl }, 1, &pd, 0, 0 };
        IMFPMediaItem *item = NULL;

        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        if (setjmp(g_seh_jmp) == 0) {
            IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src.iface, TRUE, 0, &item);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1 && item == NULL, "SIB-H15P5-15 A caught=%ld", (long)g_seh_caught);
        CHECK(src.refs == 1 && pd.refs == 1,
              "SIB-H15P5-15 A ref leak on GetStreamDescriptorCount SEH: src.refs=%ld pd.refs=%ld",
              (long)src.refs, (long)pd.refs);
        CHECK(src.shutdown_called == 0, "SIB-H15P5-15 A caller source must not be shut down (%d)", src.shutdown_called);
    }

    /* Sub-case B: SEH unwind during pd->AddRef() itself (after orig_obj and src already retained) */
    {
        FakePD pd = { { &g_fpd_vtbl }, 1, 1, 0, 0 };
        FakeSrc src = { { &g_fsrc_vtbl }, 1, &pd, 0, 0 };
        IMFPMediaItem *item = NULL;

        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        if (setjmp(g_seh_jmp) == 0) {
            IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src.iface, TRUE, 0, &item);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1 && item == NULL, "SIB-H15P5-15 B caught=%ld", (long)g_seh_caught);
        CHECK(src.refs == 1 && pd.refs == 1,
              "SIB-H15P5-15 B ref leak on pd->AddRef SEH: src.refs=%ld pd.refs=%ld",
              (long)src.refs, (long)pd.refs);
        CHECK(src.shutdown_called == 0, "SIB-H15P5-15 B caller source must not be shut down (%d)", src.shutdown_called);
    }

    /* Sub-case C: normal CreateMediaItemFromObject + Release returns refs to 1 */
    {
        FakePD pd = { { &g_fpd_vtbl }, 1, 0, 0, 0 };
        FakeSrc src = { { &g_fsrc_vtbl }, 1, &pd, 0, 0 };
        IMFPMediaItem *item = NULL;
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src.iface, TRUE, 0x1234, &item);
        CHECK(SUCCEEDED(hr) && item != NULL, "SIB-H15P5-15 C CreateMediaItemFromObject hr=0x%08lx", (unsigned long)hr);
        if (item) {
            DWORD_PTR ud = 0;
            CHECK(SUCCEEDED(IMFPMediaItem_GetUserData(item, &ud)) && ud == 0x1234, "SIB-H15P5-15 C GetUserData");
            IMFPMediaItem_Release(item);
        }
        CHECK(src.refs == 1 && pd.refs == 1,
              "SIB-H15P5-15 C post-Release refs: src.refs=%ld pd.refs=%ld", (long)src.refs, (long)pd.refs);
    }

    IMFPMediaPlayer_Shutdown(player);
    IMFPMediaPlayer_Release(player);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--dbg-child") == 0) {
        Sleep(5000);
        return 0;
    }

    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "--h15n11") == 0) test_h15n11_debugapi_postblock();
    if (!only || strcmp(only, "--comm") == 0) test_sib_h15p6_6_comm_postwait();
    if (!only || strcmp(only, "--wsd") == 0) test_sib_h15p6_20_wsd_com_probe();
    if (!only || strcmp(only, "--mfengine") == 0) test_sib_h15p5_4_mfengine_selfpin();
    if (!only || strcmp(only, "--mfplay") == 0) test_sib_h15p5_15_mfplay_ctor_seh();

    MFShutdown();
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails != 0) {
        printf("TEST_H15_CLN_C_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15_CLN_C_1440 OK\n");
    return 0;
}
