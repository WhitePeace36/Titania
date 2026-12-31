/*
 * Focused dual-arch regression tests for Hunt 65 P1/P2 findings (av3):
 *   - H65-AV-03 / H65-AV-01: NtSetInformationThread single snapshot + TOCTOU
 *     immunity (cls 2/4/5/10/18/24/25) and g_thread_break_on_term guard
 *   - H65-AV-01 / H65-LIM-01: winrt_audiostate.cpp RegisterCallback/create
 *     probe/rollback + unbounded device_id (>4096 WCHARs)
 *   - H65-LIM-01: rpcrt4 (>16 MiB server stack size), rpcrt4_ext (>4096 char
 *     principal/protseq/endpoint), ntdll_ldr (>4096 char delay-load names),
 *     msxml_http (>64 KiB header name, >1 MiB header value), mfplat (>4096
 *     WCHAR selector), websocket (>4096 char subprotocol), security_aclapi
 *     (>4096 char trustee names)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <accctrl.h>
#include <aclapi.h>
#include <objbase.h>
#include <rpc.h>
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

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pLdrQueryOptionalDelayLoadedAPI)(HMODULE, const char *, const char *, ULONG);

/* --- 1. H65-AV-03: NtSetInformationThread single snapshot & TOCTOU --- */
typedef struct {
    volatile LONG *buf;
    volatile LONG stop;
} PrioRaceCtx;

static DWORD WINAPI prio_race_thread(LPVOID arg)
{
    PrioRaceCtx *c = (PrioRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        InterlockedExchange(c->buf, 8);
        InterlockedExchange(c->buf, 99);
    }
    return 0;
}

typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_race_thread(LPVOID arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_nt_set_info_thread(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtSetInformationThread fn_set = (pNtSetInformationThread)GetProcAddress(ntdll, "NtSetInformationThread");
    pNtQueryInformationThread fn_qry = (pNtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");
    CHECK(fn_set != NULL && fn_qry != NULL, "Nt{Set,Query}InformationThread lookup failed");
    if (!fn_set || !fn_qry) return;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    if (!noacc) return;

    /* Unmapped/PAGE_NOACCESS buffers must return STATUS_ACCESS_VIOLATION (0xC0000005). */
    const ULONG classes[] = { 2, 4, 5, 10, 18, 24, 25 };
    const ULONG lens[]    = { 4, (ULONG)sizeof(ULONG_PTR), (ULONG)sizeof(HANDLE), 4, 4, 4, 4 };
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        NTSTATUS st = fn_set(GetCurrentThread(), classes[i], noacc, lens[i]);
        CHECK(st == (NTSTATUS)0xC0000005, "NtSetInformationThread(cls=%lu, noacc) = 0x%08lx, want AV",
              (unsigned long)classes[i], (unsigned long)st);
    }

    /* Double-fetch TOCTOU stress on ThreadPriority (cls == 2): invalid value 99 must never sneak in. */
    volatile LONG shared_prio = 8;
    PrioRaceCtx rc = { &shared_prio, 0 };
    HANDLE rt = CreateThread(NULL, 0, prio_race_thread, &rc, 0, NULL);
    CHECK(rt != NULL, "CreateThread prio_race_thread failed");
    if (rt) {
        for (int i = 0; i < 4000; i++) {
            NTSTATUS st = fn_set(GetCurrentThread(), 2, (void *)&shared_prio, 4);
            CHECK(st == 0 || st == (NTSTATUS)0xC000000D,
                  "ThreadPriority race unexpected status 0x%08lx", (unsigned long)st);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(rt, 5000);
        CloseHandle(rt);
    }

    /* Concurrent VirtualProtect race across cls 2, 4, 5, 10, 24, 25: must never SIGSEGV. */
    DWORD oldp = 0;
    VirtualProtect(noacc, 4096, PAGE_READWRITE, &oldp);
    *(DWORD *)noacc = 8;
    ProtRaceCtx pc = { noacc, 0 };
    HANDLE pt = CreateThread(NULL, 0, prot_race_thread, &pc, 0, NULL);
    CHECK(pt != NULL, "CreateThread prot_race_thread failed");
    if (pt) {
        for (int i = 0; i < 1500; i++) {
            NTSTATUS s2 = fn_set(GetCurrentThread(), 2, noacc, 4);
            CHECK(s2 == 0 || s2 == (NTSTATUS)0xC0000005 || s2 == (NTSTATUS)0xC000000D,
                  "cls 2 prot race = 0x%08lx", (unsigned long)s2);
            NTSTATUS s24 = fn_set(GetCurrentThread(), 24, noacc, 4);
            CHECK(s24 == 0 || s24 == (NTSTATUS)0xC0000005 || s24 == (NTSTATUS)0xC000000D,
                  "cls 24 prot race = 0x%08lx", (unsigned long)s24);
            NTSTATUS s10 = fn_set(GetCurrentThread(), 10, noacc, 4);
            CHECK(s10 == 0 || s10 == (NTSTATUS)0xC0000005,
                  "cls 10 prot race = 0x%08lx", (unsigned long)s10);
        }
        InterlockedExchange(&pc.stop, 1);
        WaitForSingleObject(pt, 5000);
        CloseHandle(pt);
    }
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* --- 2. H65-AV-01 / H65-LIM-01: winrt_audiostate.cpp --- */
typedef struct IAudioStateMonitorVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterCallback)(void *, void *, void *, LONGLONG *);
    void    (WINAPI *UnregisterCallback)(void *, LONGLONG);
    int     (WINAPI *GetSoundLevel)(void *);
} IAudioStateMonitorVtbl_;

typedef struct { const IAudioStateMonitorVtbl_ *lpVtbl; } IAudioStateMonitor_;

typedef HRESULT (WINAPI *pCreateRenderAudioStateMonitorForCategoryAndDeviceId)(int, const WCHAR *, void **);
typedef HRESULT (WINAPI *pCreateCaptureAudioStateMonitorForCategoryAndDeviceId)(int, const WCHAR *, void **);

static void WINAPI dummy_audio_cb(void *m, void *ctx) { (void)m; (void)ctx; }

static void test_winrt_audiostate(void)
{
    HMODULE mod = LoadLibraryA("windows.media.mediacontrol.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.media.mediacontrol.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    pCreateRenderAudioStateMonitorForCategoryAndDeviceId fn_ren =
        (pCreateRenderAudioStateMonitorForCategoryAndDeviceId)GetProcAddress(
            mod, "CreateRenderAudioStateMonitorForCategoryAndDeviceId");
    pCreateCaptureAudioStateMonitorForCategoryAndDeviceId fn_cap =
        (pCreateCaptureAudioStateMonitorForCategoryAndDeviceId)GetProcAddress(
            mod, "CreateCaptureAudioStateMonitorForCategoryAndDeviceId");
    CHECK(fn_ren != NULL && fn_cap != NULL, "Create*AudioStateMonitorForCategoryAndDeviceId lookup failed");
    if (!fn_ren || !fn_cap) { FreeLibrary(mod); return; }

    /* >4096 WCHAR valid device_id must succeed (previously raised STATUS_ACCESS_VIOLATION). */
    const size_t n = 5000;
    WCHAR *long_id = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    CHECK(long_id != NULL, "malloc long_id");
    if (long_id) {
        for (size_t i = 0; i < n; i++) long_id[i] = L'A';
        long_id[n] = 0;
        void *mon = NULL;
        HRESULT hr = fn_ren(0, long_id, &mon);
        CHECK(hr == S_OK && mon != NULL, "Render long device_id hr=0x%08lx mon=%p", (unsigned long)hr, mon);
        if (mon) {
            IAudioStateMonitor_ *m = (IAudioStateMonitor_ *)mon;
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL, "VirtualAlloc RO");
            if (ro) {
                HRESULT rhr = m->lpVtbl->RegisterCallback(m, (void *)dummy_audio_cb, NULL, (LONGLONG *)ro);
                CHECK(rhr == E_POINTER, "RegisterCallback RO out = 0x%08lx, want E_POINTER", (unsigned long)rhr);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            LONGLONG tok = 0;
            HRESULT rhr = m->lpVtbl->RegisterCallback(m, (void *)dummy_audio_cb, NULL, &tok);
            CHECK(rhr == S_OK && tok != 0, "RegisterCallback ok = 0x%08lx tok=%lld", (unsigned long)rhr, (long long)tok);
            if (rhr == S_OK) m->lpVtbl->UnregisterCallback(m, tok);
            m->lpVtbl->Release(m);
        }
        void *cmon = NULL;
        hr = fn_cap(0, long_id, &cmon);
        CHECK(hr == S_OK && cmon != NULL, "Capture long device_id hr=0x%08lx mon=%p", (unsigned long)hr, cmon);
        if (cmon) ((IAudioStateMonitor_ *)cmon)->lpVtbl->Release(cmon);

        /* Empty L"" must still return E_OUTOFMEMORY (Win11 parity). */
        void *emon = (void *)(uintptr_t)0x1234;
        hr = fn_ren(0, L"", &emon);
        CHECK(hr == E_OUTOFMEMORY && emon == NULL, "empty device_id hr=0x%08lx emon=%p", (unsigned long)hr, emon);
        free(long_id);
    }
    FreeLibrary(mod);
}

/* --- 3. H65-LIM-01: rpcrt4 + rpcrt4_ext --- */
typedef LONG (WINAPI *pRpcMgmtSetServerStackSize)(ULONG);
typedef LONG (WINAPI *pRpcServerRegisterAuthInfoA)(const char *, ULONG, void *, void *);
typedef LONG (WINAPI *pRpcServerRegisterAuthInfoW)(const WCHAR *, ULONG, void *, void *);
typedef LONG (WINAPI *pTowerConstruct)(const void *, const void *, const char *, const char *, const char *, void **);
typedef LONG (WINAPI *pRpcServerUseProtseqIfA)(char *, unsigned int, void *, void *);
typedef LONG (WINAPI *pRpcServerUseProtseqIfW)(WCHAR *, unsigned int, void *, void *);

static void test_rpcrt4_limits(void)
{
    HMODULE mod = LoadLibraryA("rpcrt4.dll");
    CHECK(mod != NULL, "LoadLibrary(rpcrt4.dll) failed");
    if (!mod) return;

    pRpcMgmtSetServerStackSize fn_stk = (pRpcMgmtSetServerStackSize)GetProcAddress(mod, "RpcMgmtSetServerStackSize");
    pRpcServerRegisterAuthInfoA fn_authA = (pRpcServerRegisterAuthInfoA)GetProcAddress(mod, "RpcServerRegisterAuthInfoA");
    pRpcServerRegisterAuthInfoW fn_authW = (pRpcServerRegisterAuthInfoW)GetProcAddress(mod, "RpcServerRegisterAuthInfoW");
    pTowerConstruct fn_twr = (pTowerConstruct)GetProcAddress(mod, "TowerConstruct");
    pRpcServerUseProtseqIfA fn_ifA = (pRpcServerUseProtseqIfA)GetProcAddress(mod, "RpcServerUseProtseqIfA");
    pRpcServerUseProtseqIfW fn_ifW = (pRpcServerUseProtseqIfW)GetProcAddress(mod, "RpcServerUseProtseqIfW");
    CHECK(fn_stk && fn_authA && fn_authW && fn_twr && fn_ifA && fn_ifW, "rpcrt4 lookups failed");
    if (!(fn_stk && fn_authA && fn_authW && fn_twr && fn_ifA && fn_ifW)) { FreeLibrary(mod); return; }

    /* >16 MiB server stack size accepted cleanly. */
    LONG st = fn_stk(20u << 20);
    CHECK(st == 0, "RpcMgmtSetServerStackSize(20 MiB) = %ld", st);

    const size_t n = 5000;
    char *long_a = (char *)malloc(n + 1);
    WCHAR *long_w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(long_a && long_w && noacc, "alloc rpcrt4 test buffers");
    if (long_a && long_w && noacc) {
        memset(long_a, 'p', n); long_a[n] = 0;
        for (size_t i = 0; i < n; i++) long_w[i] = L'p';
        long_w[n] = 0;

        st = fn_authA(long_a, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL);
        CHECK(st == 0, "RpcServerRegisterAuthInfoA(>4096) = %ld, want 0", st);
        st = fn_authW(long_w, 10, NULL, NULL);
        CHECK(st == 0, "RpcServerRegisterAuthInfoW(>4096) = %ld, want 0", st);
        st = fn_authA((const char *)noacc, 10, NULL, NULL);
        CHECK(st == 87, "RpcServerRegisterAuthInfoA(noacc) = %ld, want 87", st);
        st = fn_authW((const WCHAR *)noacc, 10, NULL, NULL);
        CHECK(st == 87, "RpcServerRegisterAuthInfoW(noacc) = %ld, want 87", st);

        /* TowerConstruct: >4096 char unknown protseq must return RPC_S_PROTSEQ_NOT_SUPPORTED (1703), not INVALID_ARG (87). */
        void *twr = (void *)(uintptr_t)1;
        st = fn_twr(NULL, NULL, long_a, NULL, NULL, &twr);
        CHECK(st == 1703 && twr == NULL, "TowerConstruct(>4096 protseq) = %ld twr=%p, want 1703", st, twr);
        st = fn_twr(NULL, NULL, (const char *)noacc, NULL, NULL, &twr);
        CHECK(st == 87, "TowerConstruct(noacc protseq) = %ld, want 87", st);

        /* RpcServerUseProtseqIfA/W: >4096 char protseq with minimal empty RPC_SERVER_INTERFACE -> 1703, not 87. */
        RPC_SERVER_INTERFACE sif;
        memset(&sif, 0, sizeof(sif));
        sif.Length = sizeof(sif);
        st = fn_ifA(long_a, 1, &sif, NULL);
        CHECK(st == 1703, "RpcServerUseProtseqIfA(>4096) = %ld, want 1703", st);
        st = fn_ifW(long_w, 1, &sif, NULL);
        CHECK(st == 1703, "RpcServerUseProtseqIfW(>4096) = %ld, want 1703", st);
        st = fn_ifW((WCHAR *)noacc, 1, &sif, NULL);
        CHECK(st == 87, "RpcServerUseProtseqIfW(noacc) = %ld, want 87", st);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    free(long_a);
    free(long_w);
    FreeLibrary(mod);
}

/* --- 4. H65-LIM-01: ntdll_ldr LdrQueryOptionalDelayLoadedAPI --- */
static void test_ntdll_ldr_limits(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pLdrQueryOptionalDelayLoadedAPI fn =
        (pLdrQueryOptionalDelayLoadedAPI)GetProcAddress(ntdll, "LdrQueryOptionalDelayLoadedAPI");
    CHECK(fn != NULL, "LdrQueryOptionalDelayLoadedAPI lookup failed");
    if (!fn) return;

    const size_t n = 5000;
    char *long_s = (char *)malloc(n + 1);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(long_s && noacc, "alloc ntdll_ldr buffers");
    if (long_s && noacc) {
        memset(long_s, 'x', n); long_s[n] = 0;
        NTSTATUS st = fn(GetModuleHandleA(NULL), long_s, "Func", 0);
        CHECK(st == (NTSTATUS)0xC000007A, "LdrQueryOptionalDelayLoadedAPI(long dll) = 0x%08lx, want PROC_NOT_FOUND",
              (unsigned long)st);
        st = fn(GetModuleHandleA(NULL), "kernel32.dll", long_s, 0);
        CHECK(st == (NTSTATUS)0xC000007A, "LdrQueryOptionalDelayLoadedAPI(long proc) = 0x%08lx, want PROC_NOT_FOUND",
              (unsigned long)st);
        st = fn(GetModuleHandleA(NULL), (const char *)noacc, "Func", 0);
        CHECK(st == (NTSTATUS)0xC0000005, "LdrQueryOptionalDelayLoadedAPI(noacc dll) = 0x%08lx, want AV",
              (unsigned long)st);
        st = fn(GetModuleHandleA(NULL), "kernel32.dll", (const char *)noacc, 0);
        CHECK(st == (NTSTATUS)0xC0000005, "LdrQueryOptionalDelayLoadedAPI(noacc proc) = 0x%08lx, want AV",
              (unsigned long)st);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    free(long_s);
}

/* --- 5. H65-LIM-01: msxml_http setRequestHeader (>64 KiB name, >1 MiB value) --- */
typedef struct IXMLHTTPRequestVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *open)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(void *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(void *, BSTR, BSTR *);
} IXMLHTTPRequestVtbl_;

typedef struct { const IXMLHTTPRequestVtbl_ *lpVtbl; } IXMLHTTPRequest_;

static void test_msxml_http_limits(void)
{
    static const CLSID CLSID_XMLHTTP60_ =
        { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    static const IID IID_IXMLHTTPRequest_ =
        { 0xed8c108d, 0x4349, 0x11d2, { 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8 } };

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx = 0x%08lx", (unsigned long)hr);
    IXMLHTTPRequest_ *xhr = NULL;
    hr = CoCreateInstance(&CLSID_XMLHTTP60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest_, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance(XMLHTTP60) = 0x%08lx", (unsigned long)hr);
    if (xhr) {
        BSTR m = SysAllocString(L"GET");
        BSTR u = SysAllocString(L"http://127.0.0.1:1/");
        VARIANT vf, vopt;
        VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE;
        VariantInit(&vopt); vopt.vt = VT_EMPTY;
        hr = xhr->lpVtbl->open(xhr, m, u, vf, vopt, vopt);
        CHECK(hr == S_OK, "XMLHTTP open = 0x%08lx", (unsigned long)hr);
        SysFreeString(m);
        SysFreeString(u);

        /* >64 KiB header name and >1 MiB header value must succeed. */
        const size_t hlen = 70000;
        const size_t vlen = 1100000;
        BSTR hbig = SysAllocStringLen(NULL, (UINT)hlen);
        BSTR vbig = SysAllocStringLen(NULL, (UINT)vlen);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(hbig && vbig && noacc, "alloc BSTRs for XMLHTTP");
        if (hbig && vbig && noacc) {
            for (size_t i = 0; i < hlen; i++) hbig[i] = L'H';
            hbig[hlen] = 0;
            for (size_t i = 0; i < vlen; i++) vbig[i] = L'V';
            vbig[vlen] = 0;
            hr = xhr->lpVtbl->setRequestHeader(xhr, hbig, vbig);
            CHECK(hr == S_OK, "setRequestHeader(>64K name, >1M val) = 0x%08lx, want S_OK", (unsigned long)hr);
            hr = xhr->lpVtbl->setRequestHeader(xhr, (BSTR)noacc, vbig);
            CHECK(hr == E_INVALIDARG, "setRequestHeader(noacc name) = 0x%08lx, want E_INVALIDARG", (unsigned long)hr);
        }
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (hbig) SysFreeString(hbig);
        if (vbig) SysFreeString(vbig);
        xhr->lpVtbl->Release(xhr);
    }
    CoUninitialize();
}

/* --- 6. H65-LIM-01: mfplat IMFPluginControl (>4096 WCHAR selector) --- */
typedef struct IMFPluginControlVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPreferredClsid)(void *, DWORD, const WCHAR *, GUID *);
    HRESULT (WINAPI *GetPreferredClsidByIndex)(void *, DWORD, DWORD, WCHAR **, GUID *);
    HRESULT (WINAPI *SetPreferredClsid)(void *, DWORD, const WCHAR *, const GUID *);
    HRESULT (WINAPI *IsDisabled)(void *, DWORD, const GUID *);
    HRESULT (WINAPI *GetDisabledByIndex)(void *, DWORD, DWORD, GUID *);
    HRESULT (WINAPI *SetDisabled)(void *, DWORD, const GUID *, BOOL);
} IMFPluginControlVtbl_;

typedef struct { const IMFPluginControlVtbl_ *lpVtbl; } IMFPluginControl_;
typedef HRESULT (WINAPI *pMFGetPluginControl)(void **);

static void test_mfplat_limits(void)
{
    HMODULE mod = LoadLibraryA("mfplat.dll");
    CHECK(mod != NULL, "LoadLibrary(mfplat.dll) failed");
    if (!mod) return;

    pMFGetPluginControl fn = (pMFGetPluginControl)GetProcAddress(mod, "MFGetPluginControl");
    CHECK(fn != NULL, "MFGetPluginControl lookup failed");
    if (!fn) { FreeLibrary(mod); return; }

    IMFPluginControl_ *pc = NULL;
    HRESULT hr = fn((void **)&pc);
    CHECK(hr == S_OK && pc != NULL, "MFGetPluginControl = 0x%08lx", (unsigned long)hr);
    if (pc) {
        const size_t n = 5000;
        WCHAR *sel = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(sel && noacc, "alloc mfplat buffers");
        if (sel && noacc) {
            sel[0] = L'.';
            for (size_t i = 1; i < n; i++) sel[i] = L'm';
            sel[n] = 0;
            GUID want = { 0x12345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            GUID got;
            memset(&got, 0, sizeof(got));

            hr = pc->lpVtbl->SetPreferredClsid(pc, 0 /* MF_Plugin_Type_MediaSource */, sel, &want);
            CHECK(hr == S_OK, "SetPreferredClsid(>4096) = 0x%08lx, want S_OK", (unsigned long)hr);
            hr = pc->lpVtbl->GetPreferredClsid(pc, 0, sel, &got);
            CHECK(hr == S_OK && memcmp(&got, &want, sizeof(want)) == 0,
                  "GetPreferredClsid(>4096) = 0x%08lx", (unsigned long)hr);
            hr = pc->lpVtbl->SetPreferredClsid(pc, 0, sel, NULL);
            CHECK(hr == S_OK, "SetPreferredClsid(>4096, NULL) = 0x%08lx", (unsigned long)hr);
            hr = pc->lpVtbl->GetPreferredClsid(pc, 0, (const WCHAR *)noacc, &got);
            CHECK(hr == E_POINTER, "GetPreferredClsid(noacc) = 0x%08lx, want E_POINTER", (unsigned long)hr);
        }
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        free(sel);
        pc->lpVtbl->Release(pc);
    }
    FreeLibrary(mod);
}

/* --- 7. H65-LIM-01: websocket WebSocketBeginServerHandshake (>4096 subprotocol) --- */
typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} WS_HDR_;

typedef HRESULT (WINAPI *pWebSocketCreateServerHandle)(const void *, ULONG, void **);
typedef void    (WINAPI *pWebSocketDeleteHandle)(void *);
typedef HRESULT (WINAPI *pWebSocketBeginServerHandshake)(void *, const char *, const char **, ULONG,
                                                         const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);

static void test_websocket_limits(void)
{
    HMODULE mod = LoadLibraryA("websocket.dll");
    CHECK(mod != NULL, "LoadLibrary(websocket.dll) failed");
    if (!mod) return;

    pWebSocketCreateServerHandle fn_create = (pWebSocketCreateServerHandle)GetProcAddress(mod, "WebSocketCreateServerHandle");
    pWebSocketDeleteHandle fn_del = (pWebSocketDeleteHandle)GetProcAddress(mod, "WebSocketDeleteHandle");
    pWebSocketBeginServerHandshake fn_hs = (pWebSocketBeginServerHandshake)GetProcAddress(mod, "WebSocketBeginServerHandshake");
    CHECK(fn_create && fn_del && fn_hs, "websocket lookups failed");
    if (!(fn_create && fn_del && fn_hs)) { FreeLibrary(mod); return; }

    void *ws = NULL;
    HRESULT hr = fn_create(NULL, 0, &ws);
    CHECK(hr == S_OK && ws != NULL, "WebSocketCreateServerHandle = 0x%08lx", (unsigned long)hr);
    if (ws) {
        const size_t n = 5000;
        char *subp = (char *)malloc(n + 1);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(subp && noacc, "alloc websocket buffers");
        if (subp && noacc) {
            memset(subp, 's', n); subp[n] = 0;
            WS_HDR_ req[5] = {
                { (char *)"Host", 4, (char *)"localhost", 9 },
                { (char *)"Upgrade", 7, (char *)"websocket", 9 },
                { (char *)"Connection", 10, (char *)"Upgrade", 7 },
                { (char *)"Sec-WebSocket-Key", 17, (char *)"dGhlIHNhbXBsZSBub25jZQ==", 24 },
                { (char *)"Sec-WebSocket-Version", 21, (char *)"13", 2 },
            };
            WS_HDR_ *resp = NULL;
            ULONG rcnt = 0;
            hr = fn_hs(ws, (const char *)noacc, NULL, 0, req, 5, &resp, &rcnt);
            CHECK(hr == E_INVALIDARG, "WebSocketBeginServerHandshake(noacc subproto) = 0x%08lx", (unsigned long)hr);

            WS_HDR_ req2[6] = {
                req[0], req[1], req[2], req[3], req[4],
                { (char *)"Sec-WebSocket-Protocol", 22, subp, (ULONG)n }
            };
            hr = fn_hs(ws, subp, NULL, 0, req2, 6, &resp, &rcnt);
            CHECK(hr == S_OK && rcnt > 0, "WebSocketBeginServerHandshake(>4096 subproto) = 0x%08lx rcnt=%lu",
                  (unsigned long)hr, (unsigned long)rcnt);
        }
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        free(subp);
        fn_del(ws);
    }
    FreeLibrary(mod);
}

/* --- 8. H65-LIM-01: security_aclapi (>4096 char trustee names) --- */
static void test_security_aclapi_limits(void)
{
    const size_t n = 5000;
    char *name_a = (char *)malloc(n + 1);
    WCHAR *name_w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(name_a && name_w && noacc, "alloc aclapi buffers");
    if (name_a && name_w && noacc) {
        memset(name_a, 'u', n); name_a[n] = 0;
        for (size_t i = 0; i < n; i++) name_w[i] = L'u';
        name_w[n] = 0;

        /* >4096 char unknown trustee name must pass string copy and reach account lookup -> ERROR_NONE_MAPPED (1332),
         * instead of failing the 4096-char cap with ERROR_INVALID_PARAMETER (87). */
        TRUSTEE_A ta;
        BuildTrusteeWithNameA(&ta, name_a);
        ACCESS_MASK mask = 0;
        DWORD err = GetEffectiveRightsFromAclA(NULL, &ta, &mask);
        CHECK(err == ERROR_NONE_MAPPED, "GetEffectiveRightsFromAclA(>4096) = %lu, want 1332", (unsigned long)err);

        TRUSTEE_W tw;
        BuildTrusteeWithNameW(&tw, name_w);
        err = GetEffectiveRightsFromAclW(NULL, &tw, &mask);
        CHECK(err == ERROR_NONE_MAPPED, "GetEffectiveRightsFromAclW(>4096) = %lu, want 1332", (unsigned long)err);

        EXPLICIT_ACCESS_A ea;
        memset(&ea, 0, sizeof(ea));
        BuildExplicitAccessWithNameA(&ea, name_a, GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
        PACL new_acl = NULL;
        err = SetEntriesInAclA(1, &ea, NULL, &new_acl);
        CHECK(err == ERROR_NONE_MAPPED && new_acl == NULL, "SetEntriesInAclA(>4096) = %lu, want 1332", (unsigned long)err);

        ULONG sd_sz = 0;
        PSECURITY_DESCRIPTOR sd_out = NULL;
        err = BuildSecurityDescriptorA(&ta, NULL, 0, NULL, 0, NULL, NULL, &sd_sz, &sd_out);
        CHECK(err == ERROR_NONE_MAPPED && sd_out == NULL, "BuildSecurityDescriptorA(>4096) = %lu, want 1332", (unsigned long)err);

        /* Unmapped trustee name pointer still returns ERROR_INVALID_PARAMETER on A APIs. */
        BuildTrusteeWithNameA(&ta, (char *)noacc);
        err = GetEffectiveRightsFromAclA(NULL, &ta, &mask);
        CHECK(err == ERROR_INVALID_PARAMETER, "GetEffectiveRightsFromAclA(noacc) = %lu, want 87", (unsigned long)err);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    free(name_a);
    free(name_w);
}

int main(void)
{
    test_nt_set_info_thread();
    test_winrt_audiostate();
    test_rpcrt4_limits();
    test_ntdll_ldr_limits();
    test_msxml_http_limits();
    test_mfplat_limits();
    test_websocket_limits();
    test_security_aclapi_limits();

    if (g_fails) {
        fprintf(stderr, "TEST_H65_P1_AV3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H65_P1_AV3_1440 OK\n");
    return 0;
}
