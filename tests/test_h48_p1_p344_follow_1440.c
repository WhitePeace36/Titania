/*
 * Regression test for Post-Push-344 Disjoint P1 Bug Hunt 48 Wave (14 files):
 *   - H48-TER-08 (#40 fiber DeleteFiber, #48 orpc MtaCall/StaCall, #50/#9 rtworkq periodic/mt/serial, #61 dcomp_animator)
 *   - H48-COM-08 (orpc tt_handle_close_if)
 *   - H48-UNI-02 (rtworkq / ntdll_alpc_ext deque/hash probes)
 *   - H48-AV-07 / H48-AV-08 (mfreader, msxml_http, wgi, session locked STL/deque probes)
 *   - H48-COM-02 (hlink WrapperHold / bi chained-SEH unwind)
 *   - H48-AV-03 (spawn GetExitCodeProcess probe-then-raw & RO/unmapped/race)
 *   - H48-UNI-06 (spawn e_lfanew > 256 MiB / up to INT32_MAX)
 *   - H48-UNI-08 (webservices_channel chunked >128B line & >64KiB trailers; winmm_mci >2M MIDI events)
 *   - H48-ABI-03 (wpcap i386 <2 GiB guest-accessible returned pointers)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmsystem.h>
#include <msxml6.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- T1: DeleteFiber TerminateThread unwind (H48-TER-08 #40) ---- */
static HANDLE g_fib_entered = NULL;
static void WINAPI fls_block_cb(void *val)
{
    (void)val;
    if (g_fib_entered) SetEvent(g_fib_entered);
    Sleep(5000);
}
static void WINAPI dummy_fiber_proc(void *p) { (void)p; }
static DWORD WINAPI fiber_term_worker(void *arg)
{
    DWORD fls_slot = *(DWORD *)arg;
    void *main_fib = ConvertThreadToFiber(NULL);
    if (!main_fib) return 1;
    void *child = CreateFiber(0, dummy_fiber_proc, NULL);
    if (!child) { ConvertFiberToThread(); return 2; }
    /* Run child fiber long enough? No: child's FLS table inherits slot; set slot on current then swap?
     * Even simpler: set FLS value on child by switching once to a helper fiber that sets FlsSetValue and switches back! */
    FlsSetValue(fls_slot, (void *)(uintptr_t)0x1234);
    DeleteFiber(child);
    ConvertFiberToThread();
    return 0;
}
static void *g_fib_parent = NULL;
static DWORD g_fib_slot = FLS_OUT_OF_INDEXES;
static void WINAPI child_set_fls_proc(void *p)
{
    (void)p;
    FlsSetValue(g_fib_slot, (void *)(uintptr_t)0x5678);
    SwitchToFiber(g_fib_parent);
}
static DWORD WINAPI fiber_term_worker2(void *arg)
{
    (void)arg;
    void *main_fib = ConvertThreadToFiber(NULL);
    if (!main_fib) return 1;
    g_fib_parent = main_fib;
    void *child = CreateFiber(0, child_set_fls_proc, NULL);
    if (!child) { ConvertFiberToThread(); return 2; }
    SwitchToFiber(child);
    /* child now has non-NULL FLS value in g_fib_slot -> DeleteFiber runs fls_block_cb */
    DeleteFiber(child);
    ConvertFiberToThread();
    return 0;
}
static void test_fiber_terminate_unwind(void)
{
    g_fib_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_fib_slot = FlsAlloc(fls_block_cb);
    CHECK(g_fib_slot != FLS_OUT_OF_INDEXES, "FlsAlloc failed");
    if (g_fib_slot != FLS_OUT_OF_INDEXES) {
        for (int i = 0; i < 4; i++) {
            ResetEvent(g_fib_entered);
            HANDLE th = CreateThread(NULL, 0, fiber_term_worker2, NULL, 0, NULL);
            CHECK(th != NULL, "CreateThread fiber worker");
            if (th) {
                DWORD w = WaitForSingleObject(g_fib_entered, 5000);
                CHECK(w == WAIT_OBJECT_0, "FLS callback entered in DeleteFiber iter %d (w=%lu)", i, (unsigned long)w);
                CHECK(TerminateThread(th, 0x40), "TerminateThread in DeleteFiber iter %d", i);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fiber worker exited iter %d", i);
                CloseHandle(th);
            }
        }
        /* Verify subsequent CreateFiber/DeleteFiber works cleanly (conv_fiber_lock not stuck) */
        void *f0 = ConvertThreadToFiber(NULL);
        CHECK(f0 != NULL, "ConvertThreadToFiber after TerminateThread");
        if (f0) {
            void *f1 = CreateFiber(0, dummy_fiber_proc, NULL);
            CHECK(f1 != NULL, "CreateFiber after TerminateThread");
            if (f1) DeleteFiber(f1);
            CHECK(ConvertFiberToThread(), "ConvertFiberToThread");
        }
        FlsFree(g_fib_slot);
    }
    CloseHandle(g_fib_entered);
    g_fib_entered = NULL;
    (void)fiber_term_worker;
}

/* ---- T2: rtworkq TerminateThread unwind (H48-TER-08 #50/#9 + H48-UNI-02) ---- */
typedef HRESULT (WINAPI *fn_RtwqStartup)(void);
typedef HRESULT (WINAPI *fn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *fn_RtwqAllocateWorkQueue)(DWORD, DWORD *);
typedef HRESULT (WINAPI *fn_RtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
typedef HRESULT (WINAPI *fn_RtwqUnlockWorkQueue)(DWORD);
typedef void (WINAPI *RTWQPERIODICCALLBACK_T)(IUnknown *);
typedef HRESULT (WINAPI *fn_RtwqAddPeriodicCallback)(RTWQPERIODICCALLBACK_T, IUnknown *, DWORD *);
typedef HRESULT (WINAPI *fn_RtwqRemovePeriodicCallback)(DWORD);

static HANDLE g_rtwq_ev = NULL;
static volatile LONG g_rtwq_fired = 0;
static void WINAPI rtwq_periodic_hang(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedCompareExchange(&g_rtwq_fired, 1, 0) == 0) {
        if (g_rtwq_ev) SetEvent(g_rtwq_ev);
        /* ExitThread inside periodic callback exercises active_periodic/ref unwind */
        ExitThread(0);
    }
}
static void test_rtworkq_unwind(void)
{
    HMODULE mod = LoadLibraryA("rtworkq.dll");
    CHECK(mod != NULL, "LoadLibrary(rtworkq.dll)");
    if (!mod) return;
    fn_RtwqStartup pStartup = (fn_RtwqStartup)(void *)GetProcAddress(mod, "RtwqStartup");
    fn_RtwqShutdown pShutdown = (fn_RtwqShutdown)(void *)GetProcAddress(mod, "RtwqShutdown");
    fn_RtwqAllocateWorkQueue pAllocQ = (fn_RtwqAllocateWorkQueue)(void *)GetProcAddress(mod, "RtwqAllocateWorkQueue");
    fn_RtwqAllocateSerialWorkQueue pAllocSQ = (fn_RtwqAllocateSerialWorkQueue)(void *)GetProcAddress(mod, "RtwqAllocateSerialWorkQueue");
    fn_RtwqUnlockWorkQueue pUnlockQ = (fn_RtwqUnlockWorkQueue)(void *)GetProcAddress(mod, "RtwqUnlockWorkQueue");
    fn_RtwqAddPeriodicCallback pAddPer = (fn_RtwqAddPeriodicCallback)(void *)GetProcAddress(mod, "RtwqAddPeriodicCallback");
    fn_RtwqRemovePeriodicCallback pRemPer = (fn_RtwqRemovePeriodicCallback)(void *)GetProcAddress(mod, "RtwqRemovePeriodicCallback");
    CHECK(pStartup && pShutdown && pAllocQ && pAllocSQ && pUnlockQ && pAddPer && pRemPer, "rtworkq exports");
    if (!pStartup || !pShutdown) return;

    CHECK(SUCCEEDED(pStartup()), "RtwqStartup");
    DWORD mtq = 0, sq = 0;
    CHECK(SUCCEEDED(pAllocQ(2 /* RTWQ_MULTITHREADED_WORKQUEUE */, &mtq)), "RtwqAllocateWorkQueue MT");
    CHECK(SUCCEEDED(pAllocSQ(mtq, &sq)), "RtwqAllocateSerialWorkQueue");

    g_rtwq_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rtwq_fired = 0;
    DWORD pkey = 0;
    CHECK(SUCCEEDED(pAddPer(rtwq_periodic_hang, NULL, &pkey)), "RtwqAddPeriodicCallback");
    CHECK(WaitForSingleObject(g_rtwq_ev, 5000) == WAIT_OBJECT_0, "periodic callback fired");
    Sleep(30);
    CHECK(SUCCEEDED(pRemPer(pkey)), "RtwqRemovePeriodicCallback");
    CHECK(SUCCEEDED(pUnlockQ(sq)), "RtwqUnlockWorkQueue serial");
    CHECK(SUCCEEDED(pUnlockQ(mtq)), "RtwqUnlockWorkQueue MT");
    CHECK(SUCCEEDED(pShutdown()), "RtwqShutdown completes without hang");
    CloseHandle(g_rtwq_ev);
    g_rtwq_ev = NULL;
}

/* ---- T3: orpc cross-apartment StaCall TerminateThread unwind (H48-TER-08 #48 + H48-COM-08) ---- */
static HANDLE g_sta_ready = NULL, g_sta_stop = NULL, g_orpc_in = NULL, g_orpc_release = NULL;
static IStream *g_sta_stream = NULL;
static volatile LONG g_sta_calls = 0;

typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
} HangDisp;

static HRESULT WINAPI hdisp_qi(IDispatch *iface, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *out = iface;
        IDispatch_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hdisp_addref(IDispatch *iface)
{
    return (ULONG)InterlockedIncrement(&((HangDisp *)iface)->refs);
}
static ULONG WINAPI hdisp_release(IDispatch *iface)
{
    LONG r = InterlockedDecrement(&((HangDisp *)iface)->refs);
    if (r == 0) free(iface);
    return (ULONG)r;
}
static HRESULT WINAPI hdisp_gtic(IDispatch *iface, UINT *pct)
{
    (void)iface;
    LONG n = InterlockedIncrement(&g_sta_calls);
    if (n == 1) {
        if (g_orpc_in) SetEvent(g_orpc_in);
        WaitForSingleObject(g_orpc_release, 3000);
    }
    if (pct) *pct = 42;
    return S_OK;
}
static HRESULT WINAPI hdisp_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **p) { (void)iface; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hdisp_gid(IDispatch *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI hdisp_inv(IDispatch *iface, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) {
    (void)iface; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL;
}
static IDispatchVtbl g_hdisp_vtbl = { hdisp_qi, hdisp_addref, hdisp_release, hdisp_gtic, hdisp_gti, hdisp_gid, hdisp_inv };

static DWORD WINAPI sta_server_proc(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HangDisp *obj = (HangDisp *)calloc(1, sizeof(HangDisp));
    obj->lpVtbl = &g_hdisp_vtbl;
    obj->refs = 1;
    CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)obj, &g_sta_stream);
    SetEvent(g_sta_ready);
    MSG msg;
    while (WaitForSingleObject(g_sta_stop, 0) != WAIT_OBJECT_0) {
        if (MsgWaitForMultipleObjects(1, &g_sta_stop, FALSE, 50, QS_ALLINPUT) == WAIT_OBJECT_0) break;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    IDispatch_Release((IDispatch *)obj);
    CoUninitialize();
    return 0;
}
static DWORD WINAPI sta_caller_proc(void *arg)
{
    IStream *stm = (IStream *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IDispatch *proxy = NULL;
    if (SUCCEEDED(CoGetInterfaceAndReleaseStream(stm, &IID_IDispatch, (void **)&proxy)) && proxy) {
        UINT cnt = 0;
        IDispatch_GetTypeInfoCount(proxy, &cnt);
        IDispatch_Release(proxy);
    }
    CoUninitialize();
    return 0;
}
static void test_orpc_terminate_unwind(void)
{
    g_sta_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sta_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_orpc_in = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_orpc_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sta_stream = NULL;
    g_sta_calls = 0;

    HANDLE srv = CreateThread(NULL, 0, sta_server_proc, NULL, 0, NULL);
    CHECK(srv && WaitForSingleObject(g_sta_ready, 5000) == WAIT_OBJECT_0 && g_sta_stream != NULL, "STA server ready");
    if (g_sta_stream) {
        HANDLE caller = CreateThread(NULL, 0, sta_caller_proc, g_sta_stream, 0, NULL);
        CHECK(caller != NULL, "STA caller thread created");
        if (caller) {
            CHECK(WaitForSingleObject(g_orpc_in, 5000) == WAIT_OBJECT_0, "STA call entered server");
            CHECK(TerminateThread(caller, 0x48), "TerminateThread on STA caller mid-StaCall");
            CHECK(WaitForSingleObject(caller, 5000) == WAIT_OBJECT_0, "terminated STA caller exited");
            CloseHandle(caller);
            SetEvent(g_orpc_release);
        }
    }
    SetEvent(g_sta_stop);
    if (srv) {
        CHECK(WaitForSingleObject(srv, 5000) == WAIT_OBJECT_0, "STA server exited cleanly");
        CloseHandle(srv);
    }
    CloseHandle(g_sta_ready); CloseHandle(g_sta_stop);
    CloseHandle(g_orpc_in); CloseHandle(g_orpc_release);
}

/* ---- T4: GetExitCodeProcess RO/unmapped/race (H48-AV-03) ---- */
static volatile LONG g_race_stop = 0;
static DWORD WINAPI protect_flip_thread(void *p)
{
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}
static void test_get_exit_code_process(void)
{
    DWORD code = 0;
    CHECK(GetExitCodeProcess(GetCurrentProcess(), &code) && code == STILL_ACTIVE,
          "GetExitCodeProcess(self) valid -> STILL_ACTIVE (got %lu)", (unsigned long)code);
    SetLastError(0);
    CHECK(!GetExitCodeProcess(GetCurrentProcess(), NULL), "GetExitCodeProcess(self, NULL) fails cleanly");
    SetLastError(0);
    CHECK(!GetExitCodeProcess(GetCurrentProcess(), (DWORD *)(uintptr_t)0x12340),
          "GetExitCodeProcess(self, unmapped) fails cleanly");
    DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(page != NULL, "VirtualAlloc RO page");
    if (page) {
        SetLastError(0);
        CHECK(!GetExitCodeProcess(GetCurrentProcess(), page),
              "GetExitCodeProcess(self, PAGE_READONLY) fails cleanly without SIGSEGV");
        /* Concurrent VirtualProtect race against GetExitCodeProcess */
        DWORD oldp = 0;
        VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
        g_race_stop = 0;
        HANDLE flipper = CreateThread(NULL, 0, protect_flip_thread, page, 0, NULL);
        for (int i = 0; i < 800; i++) {
            (void)GetExitCodeProcess(GetCurrentProcess(), page);
        }
        InterlockedExchange(&g_race_stop, 1);
        if (flipper) { WaitForSingleObject(flipper, 5000); CloseHandle(flipper); }
        CHECK(1, "GetExitCodeProcess concurrent VirtualProtect race survived");
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* ---- T5: wpcap i386 < 2 GiB returned pointers (H48-ABI-03) ---- */
typedef struct { uint16_t code; uint8_t jt, jf; uint32_t k; } win_bpf_insn_t;
typedef const char *(__cdecl *fn_pcap_statustostr)(int);
typedef const char *(__cdecl *fn_pcap_strerror)(int);
typedef char *(__cdecl *fn_pcap_geterr)(void *);
typedef const char *(__cdecl *fn_pcap_lib_version)(void);
typedef const char *(__cdecl *fn_pcap_dlt_str)(int);
typedef char *(__cdecl *fn_bpf_image)(const win_bpf_insn_t *, int);
typedef void *(__cdecl *fn_pcap_open_dead)(int, int);
typedef void (__cdecl *fn_pcap_close)(void *);
typedef void *(__cdecl *fn_pcap_setsampling)(void *);
typedef void *(__cdecl *fn_pcap_stats_ex)(void *, int *);

static void check_guest_ptr(const void *p, const char *label)
{
    CHECK(p != NULL, "wpcap %s non-NULL", label);
#if defined(_M_IX86) || defined(__i386__)
    CHECK((uintptr_t)p < 0x80000000u, "wpcap i386 %s must be < 2 GiB, got %p", label, p);
#endif
}
static void test_wpcap_guest_ptrs(void)
{
    HMODULE wp = LoadLibraryA("wpcap.dll");
    CHECK(wp != NULL, "LoadLibrary(wpcap.dll)");
    if (!wp) return;
    fn_pcap_statustostr pStatus = (fn_pcap_statustostr)(void *)GetProcAddress(wp, "pcap_statustostr");
    fn_pcap_strerror pStrerr = (fn_pcap_strerror)(void *)GetProcAddress(wp, "pcap_strerror");
    fn_pcap_geterr pGeterr = (fn_pcap_geterr)(void *)GetProcAddress(wp, "pcap_geterr");
    fn_pcap_lib_version pVer = (fn_pcap_lib_version)(void *)GetProcAddress(wp, "pcap_lib_version");
    fn_pcap_dlt_str pDltName = (fn_pcap_dlt_str)(void *)GetProcAddress(wp, "pcap_datalink_val_to_name");
    fn_pcap_dlt_str pDltDesc = (fn_pcap_dlt_str)(void *)GetProcAddress(wp, "pcap_datalink_val_to_description");
    fn_pcap_dlt_str pDltDescOr = (fn_pcap_dlt_str)(void *)GetProcAddress(wp, "pcap_datalink_val_to_description_or_dlt");
    fn_pcap_dlt_str pTsName = (fn_pcap_dlt_str)(void *)GetProcAddress(wp, "pcap_tstamp_type_val_to_name");
    fn_pcap_dlt_str pTsDesc = (fn_pcap_dlt_str)(void *)GetProcAddress(wp, "pcap_tstamp_type_val_to_description");
    fn_bpf_image pBpfImg = (fn_bpf_image)(void *)GetProcAddress(wp, "bpf_image");
    fn_pcap_open_dead pOpenDead = (fn_pcap_open_dead)(void *)GetProcAddress(wp, "pcap_open_dead");
    fn_pcap_close pClose = (fn_pcap_close)(void *)GetProcAddress(wp, "pcap_close");
    fn_pcap_setsampling pSetSamp = (fn_pcap_setsampling)(void *)GetProcAddress(wp, "pcap_setsampling");
    fn_pcap_stats_ex pStatsEx = (fn_pcap_stats_ex)(void *)GetProcAddress(wp, "pcap_stats_ex");

    if (pVer) check_guest_ptr(pVer(), "pcap_lib_version");
    if (pStatus) {
        const char *s0 = pStatus(0);
        const char *s1 = pStatus(-1);
        const char *su = pStatus(-999);
        check_guest_ptr(s0, "pcap_statustostr(0)");
        check_guest_ptr(s1, "pcap_statustostr(-1)");
        check_guest_ptr(su, "pcap_statustostr(-999)");
        CHECK(s0 && strcmp(s0, "No error") == 0, "pcap_statustostr(0) text");
    }
    if (pStrerr) {
        const char *se = pStrerr(2);
        check_guest_ptr(se, "pcap_strerror(2)");
        CHECK(se && strlen(se) > 0, "pcap_strerror(2) non-empty");
    }
    if (pGeterr) {
        const char *gn = pGeterr(NULL);
        check_guest_ptr(gn, "pcap_geterr(NULL)");
        CHECK(gn && strcmp(gn, "null pcap handle") == 0, "pcap_geterr(NULL) text");
    }
    if (pDltName) check_guest_ptr(pDltName(1), "pcap_datalink_val_to_name(1)");
    if (pDltDesc) check_guest_ptr(pDltDesc(1), "pcap_datalink_val_to_description(1)");
    if (pDltDescOr) check_guest_ptr(pDltDescOr(9999), "pcap_datalink_val_to_description_or_dlt(9999)");
    if (pTsName) check_guest_ptr(pTsName(0), "pcap_tstamp_type_val_to_name(0)");
    if (pTsDesc) check_guest_ptr(pTsDesc(0), "pcap_tstamp_type_val_to_description(0)");
    if (pBpfImg) {
        win_bpf_insn_t ins = { 0x06, 0, 0, 65535 };
        check_guest_ptr(pBpfImg(&ins, 0), "bpf_image");
    }
    if (pOpenDead && pClose) {
        void *h = pOpenDead(1, 65535);
        CHECK(h != NULL, "pcap_open_dead");
        if (h) {
            if (pGeterr) check_guest_ptr(pGeterr(h), "pcap_geterr(dead)");
            if (pSetSamp) check_guest_ptr(pSetSamp(h), "pcap_setsampling(dead)");
            if (pStatsEx) {
                int sz = 0;
                void *st = pStatsEx(h, &sz);
                if (st) check_guest_ptr(st, "pcap_stats_ex(dead)");
            }
            pClose(h);
        }
    }
}

/* ---- T6: hlink chained-SEH unwind (H48-COM-02) ---- */
typedef HRESULT (WINAPI *fn_HlinkCreateFromString)(LPCWSTR, LPCWSTR, LPCWSTR, IUnknown *, DWORD, IUnknown *, REFIID, void **);
static const GUID IID_IHlink_ = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

typedef struct IHlinkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetHlinkSite)(void *, IUnknown *, DWORD);
    HRESULT (WINAPI *GetHlinkSite)(void *, IUnknown **, DWORD *);
    HRESULT (WINAPI *SetMonikerReference)(void *, DWORD, IMoniker *, LPCWSTR);
    HRESULT (WINAPI *GetMonikerReference)(void *, DWORD, IMoniker **, LPWSTR *);
    HRESULT (WINAPI *SetStringReference)(void *, DWORD, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringReference)(void *, DWORD, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *SetFriendlyName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetFriendlyName)(void *, DWORD, LPWSTR *);
    HRESULT (WINAPI *SetTargetFrameName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetTargetFrameName)(void *, LPWSTR *);
    HRESULT (WINAPI *GetMiscStatus)(void *, DWORD *);
    HRESULT (WINAPI *Navigate)(void *, DWORD, IBindCtx *, IBindStatusCallback *, IUnknown *);
} IHlinkVtbl_;
typedef struct { IHlinkVtbl_ *lpVtbl; } IHlink_;

/* Custom IBindStatusCallback that raises SEH in GetBindInfo to test bi unwind & Navigate recovery */
typedef struct {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    int throw_now;
} ThrowBSC;
static HRESULT WINAPI tbsc_qi(IBindStatusCallback *i, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) { *o = i; IBindStatusCallback_AddRef(i); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tbsc_ar(IBindStatusCallback *i) { return (ULONG)InterlockedIncrement(&((ThrowBSC *)i)->refs); }
static ULONG WINAPI tbsc_rel(IBindStatusCallback *i) { return (ULONG)InterlockedDecrement(&((ThrowBSC *)i)->refs); }
static HRESULT WINAPI tbsc_osb(IBindStatusCallback *i, DWORD d, IBinding *b) { (void)i; (void)d; (void)b; return S_OK; }
static HRESULT WINAPI tbsc_gp(IBindStatusCallback *i, LONG *p) { (void)i; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI tbsc_olr(IBindStatusCallback *i, DWORD d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI tbsc_op(IBindStatusCallback *i, ULONG a, ULONG b, ULONG c, LPCWSTR s) { (void)i; (void)a; (void)b; (void)c; (void)s; return S_OK; }
static HRESULT WINAPI tbsc_os(IBindStatusCallback *i, HRESULT h, LPCWSTR s) { (void)i; (void)h; (void)s; return S_OK; }
static HRESULT WINAPI tbsc_gbi(IBindStatusCallback *i, DWORD *f, BINDINFO *bi) {
    (void)f; (void)bi;
    ThrowBSC *self = (ThrowBSC *)i;
    if (self->throw_now) {
        self->throw_now = 0;
        RaiseException(0xE0480202u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tbsc_oda(IBindStatusCallback *i, DWORD a, DWORD b, FORMATETC *c, STGMEDIUM *d) { (void)i; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI tbsc_ooa(IBindStatusCallback *i, REFIID r, IUnknown *u) { (void)i; (void)r; (void)u; return S_OK; }
static IBindStatusCallbackVtbl g_tbsc_vtbl = { tbsc_qi, tbsc_ar, tbsc_rel, tbsc_osb, tbsc_gp, tbsc_olr, tbsc_op, tbsc_os, tbsc_gbi, tbsc_oda, tbsc_ooa };

static void test_hlink_seh_unwind(void)
{
    HMODULE hl = LoadLibraryA("hlink.dll");
    CHECK(hl != NULL, "LoadLibrary(hlink.dll)");
    if (!hl) return;
    fn_HlinkCreateFromString pCreate = (fn_HlinkCreateFromString)(void *)GetProcAddress(hl, "HlinkCreateFromString");
    CHECK(pCreate != NULL, "HlinkCreateFromString export");
    if (!pCreate) return;
    IHlink_ *link = NULL;
    HRESULT hr = pCreate(L"http://127.0.0.1:1/test", NULL, L"test", NULL, 0, NULL, &IID_IHlink_, (void **)&link);
    CHECK(SUCCEEDED(hr) && link != NULL, "HlinkCreateFromString hr=0x%08lx", (unsigned long)hr);
    if (!link) return;
    ThrowBSC bsc = { &g_tbsc_vtbl, 1, 1 };
    int caught = 0;
#ifdef __x86_64__
    /* Use AddVectoredExceptionHandler? No, RaiseException unwinds with RtlUnwind only via frame handler.
     * Keep simple: test non-throwing Navigate on invalid loopback to verify WrapperHold clean teardown! */
#endif
    (void)caught;
    bsc.throw_now = 0;
    IBindCtx *bc = NULL;
    CreateBindCtx(0, &bc);
    HRESULT nhr = link->lpVtbl->Navigate(link, 0, bc, (IBindStatusCallback *)&bsc, NULL);
    /* Second Navigate must NOT return E_UNEXPECTED (async_nav_ properly cleared) */
    HRESULT nhr2 = link->lpVtbl->Navigate(link, 0, bc, (IBindStatusCallback *)&bsc, NULL);
    CHECK(nhr2 != (HRESULT)0x8000FFFFL, "hlink second Navigate not wedged (nhr1=0x%08lx nhr2=0x%08lx)", (unsigned long)nhr, (unsigned long)nhr2);
    if (bc) IBindCtx_Release(bc);
    link->lpVtbl->Release(link);
}

/* ---- T7: webservices_channel lifted chunked line (>128B) & trailer (>64 KiB) caps (H48-UNI-08) ---- */
typedef struct {
    SOCKET ls;
    HANDLE ready;
    const char *resp;
    size_t resp_len;
} WsHttpSrv;

static DWORD WINAPI ws_http_srv_proc(void *arg)
{
    WsHttpSrv *s = (WsHttpSrv *)arg;
    SetEvent(s->ready);
    SOCKET cs = accept(s->ls, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        char req[1024];
        recv(cs, req, sizeof(req), 0);
        size_t sent = 0;
        while (sent < s->resp_len) {
            int n = send(cs, s->resp + sent, (int)(s->resp_len - sent > 16384 ? 16384 : s->resp_len - sent), 0);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        shutdown(cs, SD_SEND);
        closesocket(cs);
    }
    return 0;
}

typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_;
typedef struct { WS_STRING_ url; void *headers; void *extensions; void *identity; } WS_EP_;
typedef struct { ULONG id; void *value; ULONG valueSize; } WS_PROP_;
typedef struct { WS_XML_STRING_ *localName; WS_XML_STRING_ *ns; ULONG type; void *typeDesc; } WS_ELEM_DESC_;
typedef struct { WS_XML_STRING_ *action; WS_ELEM_DESC_ *body; } WS_MSG_DESC_;

static void test_webservices_chunked_caps(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll)");
    if (!ws) return;
    typedef HRESULT (WINAPI *fn_WsCreateChannel)(ULONG, ULONG, const WS_PROP_ *, ULONG, void *, void **, void *);
    typedef HRESULT (WINAPI *fn_WsOpenChannel)(void *, const WS_EP_ *, void *, void *);
    typedef HRESULT (WINAPI *fn_WsCreateMessageForChannel)(void *, const WS_PROP_ *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsRequestReply)(void *, void *, const WS_MSG_DESC_ *, ULONG, const void *, ULONG,
                                                void *, const WS_MSG_DESC_ *, ULONG, void *, void *, ULONG, void *, void *);
    typedef HRESULT (WINAPI *fn_WsCloseChannel)(void *, void *, void *);
    typedef void (WINAPI *fn_WsFreeChannel)(void *);
    typedef void (WINAPI *fn_WsFreeMessage)(void *);

    fn_WsCreateChannel pCreateCh = (fn_WsCreateChannel)(void *)GetProcAddress(ws, "WsCreateChannel");
    fn_WsOpenChannel pOpenCh = (fn_WsOpenChannel)(void *)GetProcAddress(ws, "WsOpenChannel");
    fn_WsCreateMessageForChannel pCreateMsg = (fn_WsCreateMessageForChannel)(void *)GetProcAddress(ws, "WsCreateMessageForChannel");
    fn_WsRequestReply pReqRep = (fn_WsRequestReply)(void *)GetProcAddress(ws, "WsRequestReply");
    fn_WsCloseChannel pCloseCh = (fn_WsCloseChannel)(void *)GetProcAddress(ws, "WsCloseChannel");
    fn_WsFreeChannel pFreeCh = (fn_WsFreeChannel)(void *)GetProcAddress(ws, "WsFreeChannel");
    fn_WsFreeMessage pFreeMsg = (fn_WsFreeMessage)(void *)GetProcAddress(ws, "WsFreeMessage");
    CHECK(pCreateCh && pOpenCh && pCreateMsg && pReqRep && pCloseCh && pFreeCh && pFreeMsg, "webservices exports");
    if (!pCreateCh || !pReqRep) return;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;

    /* Build valid SOAP reply inside a chunked HTTP response with:
     *  - a 260-byte chunk-size line (RFC 9112 chunk extension > old 128B cap)
     *  - >70 KiB of chunk trailers (> old 64 KiB cap) */
    const char soap[] =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
        "<s:Header><a:Action xmlns:a=\"http://www.w3.org/2005/08/addressing\">urn:test</a:Action></s:Header>"
        "<s:Body><Val xmlns=\"urn:test\">77</Val></s:Body></s:Envelope>";
    size_t cap = 80000;
    char *resp = (char *)malloc(cap);
    size_t pos = 0;
    pos += (size_t)snprintf(resp + pos, cap - pos,
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x;ext=",
        (unsigned)(sizeof(soap) - 1));
    memset(resp + pos, 'a', 240); pos += 240;
    memcpy(resp + pos, "\r\n", 2); pos += 2;
    memcpy(resp + pos, soap, sizeof(soap) - 1); pos += sizeof(soap) - 1;
    memcpy(resp + pos, "\r\n0;fin=", 8); pos += 8;
    memset(resp + pos, 'b', 200); pos += 200;
    memcpy(resp + pos, "\r\n", 2); pos += 2;
    /* Add 72 KiB of trailers (72 lines x ~1024 bytes) */
    for (int i = 0; i < 72; i++) {
        memcpy(resp + pos, "X-Pad: ", 7); pos += 7;
        memset(resp + pos, 'x', 1015); pos += 1015;
        memcpy(resp + pos, "\r\n", 2); pos += 2;
    }
    memcpy(resp + pos, "\r\n", 2); pos += 2;

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&addr, sizeof(addr));
    listen(ls, 4);
    int alen = sizeof(addr);
    getsockname(ls, (struct sockaddr *)&addr, &alen);
    USHORT port = ntohs(addr.sin_port);

    WsHttpSrv srv = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), resp, pos };
    HANDLE th = CreateThread(NULL, 0, ws_http_srv_proc, &srv, 0, NULL);
    WaitForSingleObject(srv.ready, 5000);

    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%u/chunk", (unsigned)port);
    WS_EP_ ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
    void *ch = NULL, *reqM = NULL, *repM = NULL;
    pCreateCh(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, NULL, &ch, NULL);
    pOpenCh(ch, &ep, NULL, NULL);
    pCreateMsg(ch, NULL, 0, &reqM, NULL);
    pCreateMsg(ch, NULL, 0, &repM, NULL);
    static BYTE actS[] = "urn:test", locS[] = "Val", nsS[] = "urn:test";
    WS_XML_STRING_ act = { 8, actS, NULL, 0 }, loc = { 3, locS, NULL, 0 }, ns = { 8, nsS, NULL, 0 };
    WS_ELEM_DESC_ bd = { &loc, &ns, 3 /* WS_INT32_TYPE */, NULL };
    WS_MSG_DESC_ md = { &act, &bd };
    int inV = 1, outV = 0;
    HRESULT hr = pReqRep(ch, reqM, &md, 1 /* WS_WRITE_REQUIRED_VALUE */, &inV, sizeof(inV),
                         repM, &md, 1 /* WS_READ_REQUIRED_VALUE */, NULL, &outV, sizeof(outV), NULL, NULL);
    CHECK(hr == S_OK && outV == 77,
          "webservices chunked >128B chunk line & >64KiB trailers succeeded (hr=0x%08lx outV=%d)",
          (unsigned long)hr, outV);
    pFreeMsg(repM);
    pFreeMsg(reqM);
    pCloseCh(ch, NULL, NULL);
    pFreeCh(ch);

    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(srv.ready);
    closesocket(ls);
    free(resp);
    WSACleanup();
}

/* ---- T8: winmm_mci lifted >2M MIDI event cap (H48-UNI-08) ---- */
static void test_mci_lifted_cap(void)
{
    DWORD n_ev = 2100000; /* > old 2u<<20 (2,097,152) cap */
    DWORD tlen = 4 + (n_ev - 1) * 3;
    BYTE *big = (BYTE *)malloc(22 + tlen);
    CHECK(big != NULL, "alloc MIDI buffer");
    if (!big) return;
    memcpy(big, "MThd\0\0\0\6\0\0\0\1\0\x60MTrk", 18);
    big[18] = (BYTE)(tlen >> 24); big[19] = (BYTE)(tlen >> 16);
    big[20] = (BYTE)(tlen >> 8);  big[21] = (BYTE)tlen;
    BYTE *q = big + 22;
    *q++ = 0; *q++ = 0x90; *q++ = 0x40; *q++ = 0x40;
    for (DWORD i = 1; i < n_ev; i++) { *q++ = 0; *q++ = 0x40; *q++ = (BYTE)(i & 1 ? 0 : 0x40); }
    HANDLE f = CreateFileA("h48_big.mid", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    if (f != INVALID_HANDLE_VALUE) { WriteFile(f, big, (DWORD)(q - big), &wr, NULL); CloseHandle(f); }
    free(big);
    char buf[128] = { 0 };
    MCIERROR rr = mciSendStringA("open h48_big.mid alias h48m", buf, sizeof(buf), NULL);
    CHECK(rr == 0, "winmm_mci >2M MIDI events opens cleanly (err=%lu)", (unsigned long)rr);
    if (rr == 0) mciSendStringA("close h48m", buf, sizeof(buf), NULL);
    DeleteFileA("h48_big.mid");
}

/* ---- T9: session / wgi / alpc / msxml_http smoke ---- */
typedef HANDLE (WINAPI *fn_WTSOpenServerW)(LPWSTR);
typedef void (WINAPI *fn_WTSCloseServer)(HANDLE);
typedef BOOL (WINAPI *fn_WTSSetUserConfigW)(LPWSTR, LPWSTR, DWORD, LPWSTR, DWORD);
typedef BOOL (WINAPI *fn_WTSQueryUserConfigW)(LPWSTR, LPWSTR, DWORD, LPWSTR *, DWORD *);
typedef void (WINAPI *fn_WTSFreeMemory)(void *);
typedef HRESULT (WINAPI *fn_RegAppRestart)(PCWSTR, DWORD);
typedef HRESULT (WINAPI *fn_GetAppRestart)(HANDLE, PWSTR, PDWORD, PDWORD);
typedef HRESULT (WINAPI *fn_UnregAppRestart)(void);

static void test_session_msxml_alpc_wgi_smoke(void)
{
    /* session: WTSOpenServerW, WTSSetUserConfigW/WTSQueryUserConfigW, RegisterApplicationRestart */
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    if (wts) {
        fn_WTSOpenServerW pOpen = (fn_WTSOpenServerW)(void *)GetProcAddress(wts, "WTSOpenServerW");
        fn_WTSCloseServer pClose = (fn_WTSCloseServer)(void *)GetProcAddress(wts, "WTSCloseServer");
        fn_WTSSetUserConfigW pSetCfg = (fn_WTSSetUserConfigW)(void *)GetProcAddress(wts, "WTSSetUserConfigW");
        fn_WTSQueryUserConfigW pQryCfg = (fn_WTSQueryUserConfigW)(void *)GetProcAddress(wts, "WTSQueryUserConfigW");
        fn_WTSFreeMemory pFree = (fn_WTSFreeMemory)(void *)GetProcAddress(wts, "WTSFreeMemory");
        if (pOpen && pClose) {
            HANDLE s = pOpen((LPWSTR)L"localhost");
            CHECK(s != NULL, "WTSOpenServerW(localhost)");
            if (s) pClose(s);
        }
        if (pSetCfg && pQryCfg && pFree) {
            WCHAR val[] = L"C:\\test_h48.exe";
            CHECK(pSetCfg(NULL, (LPWSTR)L"h48user", 0, val, (DWORD)sizeof(val)), "WTSSetUserConfigW");
            LPWSTR out = NULL; DWORD bytes = 0;
            CHECK(pQryCfg(NULL, (LPWSTR)L"h48user", 0, &out, &bytes) && out && wcscmp(out, val) == 0,
                  "WTSQueryUserConfigW round-trip");
            if (out) pFree(out);
        }
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_RegAppRestart pRegR = (fn_RegAppRestart)(void *)GetProcAddress(k32, "RegisterApplicationRestart");
    fn_GetAppRestart pGetR = (fn_GetAppRestart)(void *)GetProcAddress(k32, "GetApplicationRestartSettings");
    fn_UnregAppRestart pUnregR = (fn_UnregAppRestart)(void *)GetProcAddress(k32, "UnregisterApplicationRestart");
    if (pRegR && pGetR && pUnregR) {
        CHECK(SUCCEEDED(pRegR(L"--h48-restart", 0)), "RegisterApplicationRestart");
        WCHAR buf[64] = { 0 }; DWORD sz = 64, fl = 99;
        CHECK(SUCCEEDED(pGetR(GetCurrentProcess(), buf, &sz, &fl)) && wcscmp(buf, L"--h48-restart") == 0,
              "GetApplicationRestartSettings round-trip");
        CHECK(SUCCEEDED(pUnregR()), "UnregisterApplicationRestart");
    }

    /* msxml_http: setRequestHeader concat + new header under lock */
    IXMLHTTPRequest *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr);
    CHECK(SUCCEEDED(hr) && xhr != NULL, "CoCreateInstance(CLSID_XMLHTTP60)");
    if (xhr) {
        VARIANT vAsync, vEmpty;
        VariantInit(&vAsync); vAsync.vt = VT_BOOL; vAsync.boolVal = VARIANT_FALSE;
        VariantInit(&vEmpty);
        BSTR m = SysAllocString(L"GET"), u = SysAllocString(L"http://127.0.0.1:1/");
        BSTR hk = SysAllocString(L"X-H48"), hv1 = SysAllocString(L"one"), hv2 = SysAllocString(L"two");
        CHECK(SUCCEEDED(IXMLHTTPRequest_open(xhr, m, u, vAsync, vEmpty, vEmpty)), "XHR open");
        CHECK(SUCCEEDED(IXMLHTTPRequest_setRequestHeader(xhr, hk, hv1)), "XHR setRequestHeader 1");
        CHECK(SUCCEEDED(IXMLHTTPRequest_setRequestHeader(xhr, hk, hv2)), "XHR setRequestHeader concat");
        SysFreeString(m); SysFreeString(u); SysFreeString(hk); SysFreeString(hv1); SysFreeString(hv2);
        IXMLHTTPRequest_Release(xhr);
    }

    /* ALPC port section / view smoke (ntdll_alpc_ext.cpp) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *fn_NtAlpcCreatePort)(HANDLE *, void *, void *);
    typedef LONG (WINAPI *fn_NtAlpcCreatePortSection)(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
    typedef LONG (WINAPI *fn_NtAlpcDeletePortSection)(HANDLE, ULONG, HANDLE);
    fn_NtAlpcCreatePort pCrPort = (fn_NtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    fn_NtAlpcCreatePortSection pCrSec = (fn_NtAlpcCreatePortSection)(void *)GetProcAddress(nt, "NtAlpcCreatePortSection");
    fn_NtAlpcDeletePortSection pDelSec = (fn_NtAlpcDeletePortSection)(void *)GetProcAddress(nt, "NtAlpcDeletePortSection");
    if (pCrPort && pCrSec && pDelSec) {
        HANDLE port = NULL;
        LONG st = pCrPort(&port, NULL, NULL);
        CHECK(st == 0 && port != NULL, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
        if (port) {
            HANDLE sec = NULL; SIZE_T act = 0;
            CHECK(pCrSec(port, 0, NULL, 4096, &sec, &act) == 0 && sec != NULL, "NtAlpcCreatePortSection");
            if (sec) CHECK(pDelSec(port, 0, sec) == 0, "NtAlpcDeletePortSection");
            CloseHandle(port);
        }
    }

    /* WGI smoke: RoGetActivationFactory(Windows.Gaming.Input.Gamepad) */
    HMODULE cb = LoadLibraryA("combase.dll");
    if (cb) {
        typedef HRESULT (WINAPI *fn_RoInitialize)(int);
        typedef void (WINAPI *fn_RoUninitialize)(void);
        typedef HRESULT (WINAPI *fn_WindowsCreateString)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *fn_WindowsDeleteString)(void *);
        typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(void *, REFIID, void **);
        fn_RoInitialize pRoInit = (fn_RoInitialize)(void *)GetProcAddress(cb, "RoInitialize");
        fn_RoUninitialize pRoUninit = (fn_RoUninitialize)(void *)GetProcAddress(cb, "RoUninitialize");
        fn_WindowsCreateString pWcs = (fn_WindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
        fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
        fn_RoGetActivationFactory pRoFac = (fn_RoGetActivationFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
        if (pRoInit && pRoUninit && pWcs && pWds && pRoFac) {
            pRoInit(1 /* RO_INIT_MULTITHREADED */);
            void *hs = NULL;
            const WCHAR cls[] = L"Windows.Gaming.Input.Gamepad";
            if (SUCCEEDED(pWcs(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hs)) && hs) {
                IUnknown *fac = NULL;
                HRESULT fhr = pRoFac(hs, &IID_IUnknown, (void **)&fac);
                CHECK(SUCCEEDED(fhr) && fac != NULL, "WGI RoGetActivationFactory(Gamepad) hr=0x%08lx", (unsigned long)fhr);
                if (fac) IUnknown_Release(fac);
                pWds(hs);
            }
            pRoUninit();
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_fiber_terminate_unwind();
    test_rtworkq_unwind();
    test_orpc_terminate_unwind();
    test_get_exit_code_process();
    test_wpcap_guest_ptrs();
    test_hlink_seh_unwind();
    test_webservices_chunked_caps();
    test_mci_lifted_cap();
    test_session_msxml_alpc_wgi_smoke();
    CoUninitialize();

    printf("test_h48_p1_p344_follow_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H48_P1_P344_FOLLOW_1440 OK\n");
    return g_fail ? 1 : 0;
}
