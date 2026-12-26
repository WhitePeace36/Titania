/*
 * Hunt-18 Gaming-First P1 Threadpool / WinRT-Net / DNS / IPv6 / ICMP Regression Test:
 *   - H18D-3  (threadpool.cpp): waiter_fence_locked & wait_set exit when waiter terminates / ExitProcess
 *   - H18D-4  (winrt_net.cpp):  ObjView::IndexOf copies IID_IUnknown off host .rodata before guest QI
 *   - H18D-5  (dnsapi.cpp):     DnsQuery_* / DnsQueryEx Authority+Additional sections (SRV glue),
 *                               RES_USE_EDNS0 (>512B + OPT), DNS_QUERY_USE_TCP_ONLY, pDnsServerList / pExtra
 *   - H18D-6  (ws2_32_dns.cpp): ipv6_out_of_reach rejects ULA (fc00::/7), DOWN/no-carrier, and no-default-route
 *   - H18D-8  (iphlpapi.cpp):   IcmpSendEcho POLLERR without RECVERR cmsg does not busy-spin 100% CPU
 *   - H18D-10 (dnsapi.cpp):     Removal of artificial count/size caps in dnsapi.cpp
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windns.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ================================================================== H18D-3: threadpool waiter_fence_locked / wait_set */

static volatile LONG g_tp_detach_mode = 0;
static PTP_WAIT g_tp_detach_wait = NULL;
static HANDLE g_tp_waiter_tid_ev = NULL;
static volatile DWORD g_tp_waiter_tid = 0;
static HANDLE g_tp_in_apc_ev = NULL;

static void WINAPI h18_tls_cb(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason != DLL_PROCESS_DETACH) return;
    if (g_tp_detach_mode == 1 && g_tp_detach_wait) {
        SetThreadpoolWait(g_tp_detach_wait, NULL, NULL);
        CloseThreadpoolWait(g_tp_detach_wait);
        g_tp_detach_wait = NULL;
    }
}

__attribute__((used, section(".CRT$XLB")))
static const PIMAGE_TLS_CALLBACK g_h18_tls_cb = h18_tls_cb;

static VOID CALLBACK capture_waiter_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)ctx; (void)timed_out;
    InterlockedExchange((volatile LONG *)&g_tp_waiter_tid, (LONG)GetCurrentThreadId());
    if (g_tp_waiter_tid_ev) SetEvent(g_tp_waiter_tid_ev);
}

static VOID CALLBACK dummy_tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT res)
{
    (void)inst; (void)w; (void)res;
    if (ctx) SetEvent((HANDLE)ctx);
}

static VOID CALLBACK waiter_block_apc(ULONG_PTR param)
{
    (void)param;
    if (g_tp_in_apc_ev) SetEvent(g_tp_in_apc_ev);
    /* Stay inside wmo_ex (t->waiting==true, wake_sleeping==false) until helper terminates this waiter */
    Sleep(5000);
}

static DWORD WINAPI term_waiter_helper(void *arg)
{
    typedef LONG (WINAPI *pfn_NtTerminateThread)(HANDLE, LONG);
    HANDLE hWaiter = (HANDLE)arg;
    pfn_NtTerminateThread pNtTerm = (pfn_NtTerminateThread)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
    /* Wait briefly so main thread enters waiter_fence_locked(), then terminate waiter */
    Sleep(80);
    if (pNtTerm) pNtTerm(hWaiter, 0);
    return 0;
}

static int child_tp_fence(void)
{
    g_tp_waiter_tid_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_in_apc_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!g_tp_waiter_tid_ev || !g_tp_in_apc_ev || !ev1 || !ev2) return 10;

    HANDLE rw = NULL;
    if (!RegisterWaitForSingleObject(&rw, ev1, capture_waiter_cb, NULL, INFINITE,
                                     WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE))
        return 11;
    SetEvent(ev1);
    if (WaitForSingleObject(g_tp_waiter_tid_ev, 3000) != WAIT_OBJECT_0) return 12;
    UnregisterWaitEx(rw, INVALID_HANDLE_VALUE);

    DWORD wtid = (DWORD)InterlockedCompareExchange((volatile LONG *)&g_tp_waiter_tid, 0, 0);
    if (!wtid) return 13;
    HANDLE hWaiter = OpenThread(THREAD_SET_CONTEXT | THREAD_TERMINATE | SYNCHRONIZE, FALSE, wtid);
    if (!hWaiter) return 14;

    PTP_WAIT w2 = CreateThreadpoolWait(dummy_tp_wait_cb, NULL, NULL);
    if (!w2) return 15;
    /* Arm on an auto-reset event (GB_EVENT) so disarm takes the waiter_fence_locked path */
    SetThreadpoolWait(w2, ev2, NULL);
    /* Allow waiter to re-enter wmo_ex with w2 in its snapshot */
    Sleep(30);

    if (!QueueUserAPC(waiter_block_apc, hWaiter, 0)) return 16;
    if (WaitForSingleObject(g_tp_in_apc_ev, 3000) != WAIT_OBJECT_0) return 17;

    /* Helper thread will TerminateThread(hWaiter) 80ms from now while main thread is inside waiter_fence_locked(). */
    HANDLE hKill = CreateThread(NULL, 0, term_waiter_helper, hWaiter, 0, NULL);
    if (!hKill) return 18;

    SetThreadpoolWait(w2, NULL, NULL);
    WaitForSingleObject(hKill, 2000);
    CloseHandle(hKill);
    CloseThreadpoolWait(w2);
    CloseHandle(hWaiter);
    CloseHandle(ev1);
    CloseHandle(ev2);
    return 42;
}

static int child_tp_detach(void)
{
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(dummy_tp_wait_cb, NULL, NULL);
    if (!ev || !w) return 20;
    SetThreadpoolWait(w, ev, NULL);
    Sleep(30);
    g_tp_detach_wait = w;
    g_tp_detach_mode = 1;
    ExitProcess(43);
}

static int run_child_mode(const char *mode, DWORD timeout_ms, DWORD *out_code)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD code = 0xFFFFFFFFu;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (out_code) *out_code = code;
    return wr == WAIT_OBJECT_0;
}

static int child_tp_rearm_dead(void)
{
    typedef BOOL (WINAPI *pfn_SetTpWaitEx)(PTP_WAIT, HANDLE, PFILETIME, PVOID);
    pfn_SetTpWaitEx pSetEx = (pfn_SetTpWaitEx)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolWaitEx");
    if (!pSetEx) return 30;
    g_tp_waiter_tid_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev3 = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE fired = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!g_tp_waiter_tid_ev || !ev1 || !ev2 || !ev3 || !fired) return 31;

    HANDLE rw = NULL;
    if (!RegisterWaitForSingleObject(&rw, ev1, capture_waiter_cb, NULL, INFINITE,
                                     WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE))
        return 32;
    SetEvent(ev1);
    if (WaitForSingleObject(g_tp_waiter_tid_ev, 3000) != WAIT_OBJECT_0) return 33;
    UnregisterWaitEx(rw, INVALID_HANDLE_VALUE);

    DWORD wtid = (DWORD)InterlockedCompareExchange((volatile LONG *)&g_tp_waiter_tid, 0, 0);
    HANDLE hWaiter = wtid ? OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, wtid) : NULL;
    if (!hWaiter) return 34;

    PTP_WAIT w2 = CreateThreadpoolWait(dummy_tp_wait_cb, fired, NULL);
    if (!w2) return 35;
    SetThreadpoolWait(w2, ev2, NULL);
    Sleep(30);

    typedef LONG (WINAPI *pfn_NtTerminateThread)(HANDLE, LONG);
    pfn_NtTerminateThread pNtTerm = (pfn_NtTerminateThread)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
    if (!pNtTerm) return 36;
    pNtTerm(hWaiter, 0);
    WaitForSingleObject(hWaiter, 2000);

    /* R1 #2: Re-arming the already-armed PTP_WAIT must move it off the terminated waiter and return TRUE */
    BOOL was = pSetEx(w2, ev3, NULL, NULL);
    if (!was) return 37;
    SetEvent(ev3);
    if (WaitForSingleObject(fired, 2000) != WAIT_OBJECT_0) return 38;
    CloseThreadpoolWait(w2);
    CloseHandle(hWaiter);
    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(ev3);
    CloseHandle(fired);
    return 44;
}

static void test_h18d3_threadpool(void)
{
    DWORD code = 0;
    int ok = run_child_mode("tp_fence", 2500, &code);
    CHECK(ok && code == 42, "H18D-3 waiter_fence_locked on waiter Terminate: ok=%d code=%lu (expected 1, 42)", ok, (unsigned long)code);

    code = 0;
    ok = run_child_mode("tp_detach", 2500, &code);
    CHECK(ok && code == 43, "H18D-3 threadpool wait teardown in DLL_PROCESS_DETACH: ok=%d code=%lu (expected 1, 43)", ok, (unsigned long)code);

    code = 0;
    ok = run_child_mode("tp_rearm_dead", 2500, &code);
    CHECK(ok && code == 44, "H18D-3 R1#2 re-arm PTP_WAIT after waiter terminated: ok=%d code=%lu (expected 1, 44)", ok, (unsigned long)code);
}

/* ================================================================== H18D-4: winrt_net ObjView::IndexOf IID stack copy */

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);

typedef struct MockInsp MockInsp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG (WINAPI *AddRef)(void *This);
    ULONG (WINAPI *Release)(void *This);
    HRESULT (WINAPI *GetIids)(void *This, ULONG *cnt, GUID **iids);
    HRESULT (WINAPI *GetRuntimeClassName)(void *This, HSTRING_ *name);
    HRESULT (WINAPI *GetTrustLevel)(void *This, int *lvl);
} MockInspVtbl;

struct MockInsp {
    const MockInspVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int bad_qi_ptr;
};

static HRESULT WINAPI mi_qi(void *This, REFIID riid, void **ppv)
{
    MockInsp *m = (MockInsp *)This;
    m->qi_calls++;
    if (!is_guest_addr(riid)) m->bad_qi_ptr++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&m->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mi_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockInsp *)This)->refs); }
static ULONG WINAPI mi_release(void *This) { return (ULONG)InterlockedDecrement(&((MockInsp *)This)->refs); }
static HRESULT WINAPI mi_getiids(void *This, ULONG *c, GUID **g) { (void)This; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mi_getname(void *This, HSTRING_ *n) { (void)This; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI mi_gettrust(void *This, int *t) { (void)This; if (t) *t = 0; return S_OK; }

static const MockInspVtbl g_mi_vtbl = { mi_qi, mi_addref, mi_release, mi_getiids, mi_getname, mi_gettrust };

/* Mock IIterator_Obj + IIterable_Obj returning one MockInsp element so ObjView::IndexOf hits BOTH QI sites */
typedef struct {
    void **lpVtbl;
    LONG refs;
    MockInsp *elem;
    int idx;
} MockIter;

static HRESULT WINAPI miter_qi(void *This, REFIID riid, void **ppv)
{
    (void)riid;
    InterlockedIncrement(&((MockIter *)This)->refs);
    *ppv = This;
    return S_OK;
}
static ULONG WINAPI miter_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockIter *)This)->refs); }
static ULONG WINAPI miter_release(void *This) { return (ULONG)InterlockedDecrement(&((MockIter *)This)->refs); }
static HRESULT WINAPI miter_cur(void *This, void **v)
{
    MockIter *it = (MockIter *)This;
    if (it->idx > 0) return E_BOUNDS;
    InterlockedIncrement(&it->elem->refs);
    *v = it->elem;
    return S_OK;
}
static HRESULT WINAPI miter_has(void *This, BYTE *v) { *v = (((MockIter *)This)->idx == 0) ? 1 : 0; return S_OK; }
static HRESULT WINAPI miter_next(void *This, BYTE *v) { ((MockIter *)This)->idx++; *v = 0; return S_OK; }
static HRESULT WINAPI miter_many(void *This, UINT32 cap, void **out, UINT32 *n) { (void)This; (void)cap; (void)out; if (n) *n = 0; return S_OK; }

static void *g_miter_vtbl[10] = {
    (void *)miter_qi, (void *)miter_addref, (void *)miter_release,
    (void *)mi_getiids, (void *)mi_getname, (void *)mi_gettrust,
    (void *)miter_cur, (void *)miter_has, (void *)miter_next, (void *)miter_many
};

typedef struct {
    void **lpVtbl;
    LONG refs;
    MockIter *iter;
} MockIterable;

static HRESULT WINAPI mitbl_qi(void *This, REFIID riid, void **ppv) { (void)riid; InterlockedIncrement(&((MockIterable *)This)->refs); *ppv = This; return S_OK; }
static ULONG WINAPI mitbl_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockIterable *)This)->refs); }
static ULONG WINAPI mitbl_release(void *This) { return (ULONG)InterlockedDecrement(&((MockIterable *)This)->refs); }
static HRESULT WINAPI mitbl_first(void *This, void **out)
{
    MockIterable *m = (MockIterable *)This;
    m->iter->idx = 0;
    InterlockedIncrement(&m->iter->refs);
    *out = m->iter;
    return S_OK;
}

static void *g_mitbl_vtbl[7] = {
    (void *)mitbl_qi, (void *)mitbl_addref, (void *)mitbl_release,
    (void *)mi_getiids, (void *)mi_getname, (void *)mi_gettrust,
    (void *)mitbl_first
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, UINT32, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(void *, void *, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(void *, UINT32, UINT32, void **, UINT32 *);
} IVectorViewVtbl_;

typedef struct { const IVectorViewVtbl_ *lpVtbl; } IVectorView_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetConnectionProfiles)(void *, IVectorView_ **);
    HRESULT (WINAPI *GetInternetConnectionProfile)(void *, void **);
    HRESULT (WINAPI *GetLanIdentifiers)(void *, IVectorView_ **);
    HRESULT (WINAPI *GetHostNames)(void *, IVectorView_ **);
    HRESULT (WINAPI *GetProxyConfigurationAsync)(void *, void *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(void *, void *, uint32_t, IVectorView_ **);
} INetInfoStaticsVtbl_;

typedef struct { const INetInfoStaticsVtbl_ *lpVtbl; } INetInfoStatics_;

static const GUID IID_INetInfoStatics_ = {
    0x5074f851, 0x950d, 0x4165, { 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea }
};

static void test_h18d4_winrt_net_indexof(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "load combase.dll");
    if (!hcb) return;
    pfn_RoInitialize pRoInit = (pfn_RoInitialize)(void *)GetProcAddress(hcb, "RoInitialize");
    pfn_RoUninitialize pRoUninit = (pfn_RoUninitialize)(void *)GetProcAddress(hcb, "RoUninitialize");
    pfn_RoGetActivationFactory pRoFac = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString");
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoFac && pWcs && pWds, "combase exports");
    if (!pRoInit || !pRoUninit || !pRoFac || !pWcs || !pWds) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const WCHAR kCls[] = L"Windows.Networking.Connectivity.NetworkInformation";
    HSTRING_ hs = NULL;
    HRESULT hr = pWcs(kCls, (UINT32)(sizeof(kCls) / sizeof(WCHAR) - 1), &hs);
    CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString hr=0x%08lx", (unsigned long)hr);
    INetInfoStatics_ *nis = NULL;
    if (hs) {
        hr = pRoFac(hs, &IID_INetInfoStatics_, (void **)&nis);
        pWds(hs);
    }
    CHECK(SUCCEEDED(hr) && nis != NULL, "RoGetActivationFactory NetworkInformation hr=0x%08lx", (unsigned long)hr);
    if (nis) {
        MockInsp elem = { &g_mi_vtbl, 1, 0, 0 };
        MockInsp needle = { &g_mi_vtbl, 1, 0, 0 };
        MockIter iter = { g_miter_vtbl, 1, &elem, 0 };
        MockIterable itbl = { g_mitbl_vtbl, 1, &iter };

        IVectorView_ *view = NULL;
        hr = nis->lpVtbl->GetSortedEndpointPairs(nis, &itbl, 0, &view);
        CHECK(SUCCEEDED(hr) && view != NULL, "GetSortedEndpointPairs hr=0x%08lx", (unsigned long)hr);
        if (view) {
            UINT32 idx = 99;
            BYTE found = 0;
            /* Search for elem (found==1, idx==0): hits BOTH item->QI and items[0]->QI */
            hr = view->lpVtbl->IndexOf(view, &elem, &idx, &found);
            CHECK(SUCCEEDED(hr) && found == 1 && idx == 0,
                  "ObjView::IndexOf(elem) hr=0x%08lx found=%u idx=%u", (unsigned long)hr, found, idx);
            CHECK(elem.qi_calls >= 2 && elem.bad_qi_ptr == 0,
                  "H18D-4 ObjView::IndexOf(elem) riid in guest range: qi=%d bad=%d", elem.qi_calls, elem.bad_qi_ptr);

            /* Search for needle (found==0): hits needle->QI and elem->QI */
            idx = 99; found = 1;
            hr = view->lpVtbl->IndexOf(view, &needle, &idx, &found);
            CHECK(SUCCEEDED(hr) && found == 0, "ObjView::IndexOf(needle) hr=0x%08lx found=%u", (unsigned long)hr, found);
            CHECK(needle.qi_calls >= 1 && needle.bad_qi_ptr == 0,
                  "H18D-4 ObjView::IndexOf(needle) riid in guest range: qi=%d bad=%d", needle.qi_calls, needle.bad_qi_ptr);

            view->lpVtbl->Release(view);
        }
        nis->lpVtbl->Release(nis);
    }
    pRoUninit();
}

/* ================================================================== H18D-5: dnsapi SRV glue / EDNS0 / TCP / ServerList */

typedef struct {
    BYTE MaxSa[32];
    DWORD DnsAddrUserDword[8];
} H18_DNS_ADDR;

typedef struct {
    DWORD MaxCount;
    DWORD AddrCount;
    DWORD Tag;
    WORD Family;
    WORD WordReserved;
    DWORD Flags;
    DWORD MatchFlag;
    DWORD Reserved1;
    DWORD Reserved2;
    H18_DNS_ADDR AddrArray[1];
} H18_DNS_ADDR_ARRAY;

typedef struct {
    ULONG Version;
    PCWSTR QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    void (WINAPI *pQueryCompletionCallback)(PVOID, PDNS_QUERY_RESULT);
    PVOID pQueryContext;
} H18_DNS_QUERY_REQUEST;

static size_t enc_dns_name(BYTE *out, const char *name)
{
    BYTE *w = out;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        *w++ = (BYTE)l;
        memcpy(w, p, l);
        w += l;
        if (!dot) break;
        p = dot + 1;
    }
    *w++ = 0;
    return (size_t)(w - out);
}

/* Build a >600-byte SRV reply with:
 *   Answer (sec=1):     SRV _game._udp.h18.test -> shard1.h18.test:7777 + large TXT (>520B to prove EDNS0!)
 *   Authority (sec=2):  NS  h18.test -> ns1.h18.test
 *   Additional (sec=3): A   shard1.h18.test -> 198.51.100.7
 *                       AAAA shard1.h18.test -> 2001:db8::7
 *                       OPT (type=41, must be skipped!) */
static int build_h18_srv_reply(const BYTE *req, int rlen, BYTE *rep, int cap, int *saw_edns0)
{
    if (rlen < 12 || cap < 1200) return 0;
    unsigned qd = (unsigned)((req[4] << 8) | req[5]);
    unsigned ar = (unsigned)((req[10] << 8) | req[11]);
    int p = 12;
    for (unsigned i = 0; i < qd; i++) {
        while (p < rlen && req[p] != 0) p += 1 + req[p];
        if (p + 5 > rlen) return 0;
        p += 5;
    }
    int qend = p;
    /* Inspect query Additional section for EDNS0 OPT (type 41) */
    if (saw_edns0) *saw_edns0 = 0;
    for (unsigned i = 0; i < ar && p < rlen; i++) {
        while (p < rlen && req[p] != 0) {
            if ((req[p] & 0xC0) == 0xC0) { p += 2; goto got_nm; }
            p += 1 + req[p];
        }
        p++;
    got_nm:
        if (p + 10 > rlen) break;
        unsigned rt = (unsigned)((req[p] << 8) | req[p + 1]);
        unsigned rd = (unsigned)((req[p + 8] << 8) | req[p + 9]);
        if (rt == 41 && saw_edns0) *saw_edns0 = 1;
        p += 10 + (int)rd;
    }

    memcpy(rep, req, (size_t)qend);
    rep[2] = 0x81; rep[3] = 0x80; /* QR=1 RD=1 RA=1 NOERROR */
    rep[4] = 0; rep[5] = 1;       /* QDCOUNT=1 */
    rep[6] = 0; rep[7] = 2;       /* ANCOUNT=2 (SRV + big TXT) */
    rep[8] = 0; rep[9] = 1;       /* NSCOUNT=1 (NS) */
    rep[10] = 0; rep[11] = 3;     /* ARCOUNT=3 (A + AAAA + OPT) */
    BYTE *w = rep + qend;

    /* Answer 1: SRV -> priority=10, weight=20, port=7777, target=shard1.h18.test */
    {
        BYTE rdata[128];
        rdata[0] = 0; rdata[1] = 10;
        rdata[2] = 0; rdata[3] = 20;
        rdata[4] = (BYTE)(7777 >> 8); rdata[5] = (BYTE)(7777 & 0xFF);
        size_t rl = 6 + enc_dns_name(rdata + 6, "shard1.h18.test");
        *w++ = 0xC0; *w++ = 0x0C;
        *w++ = 0; *w++ = 33; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 120;
        *w++ = (BYTE)(rl >> 8); *w++ = (BYTE)rl;
        memcpy(w, rdata, rl); w += rl;
    }
    /* Answer 2: TXT > 520 bytes (3 chunks of 200 bytes = 603B RDATA -> whole UDP msg > 700B!) */
    {
        *w++ = 0xC0; *w++ = 0x0C;
        *w++ = 0; *w++ = 16; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 120;
        WORD rl = 3 * 201;
        *w++ = (BYTE)(rl >> 8); *w++ = (BYTE)rl;
        for (int c = 0; c < 3; c++) {
            *w++ = 200;
            memset(w, 'A' + c, 200);
            w += 200;
        }
    }
    /* Authority 1: NS h18.test -> ns1.h18.test */
    {
        BYTE rdata[64];
        size_t rl = enc_dns_name(rdata, "ns1.h18.test");
        w += enc_dns_name(w, "h18.test");
        *w++ = 0; *w++ = 2; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 1; *w++ = 0x2C;
        *w++ = (BYTE)(rl >> 8); *w++ = (BYTE)rl;
        memcpy(w, rdata, rl); w += rl;
    }
    /* Additional 1: A shard1.h18.test -> 198.51.100.7 */
    {
        w += enc_dns_name(w, "shard1.h18.test");
        *w++ = 0; *w++ = 1; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 90;
        *w++ = 0; *w++ = 4;
        *w++ = 198; *w++ = 51; *w++ = 100; *w++ = 7;
    }
    /* Additional 2: AAAA shard1.h18.test -> 2001:db8::7 */
    {
        static const BYTE ip6[16] = { 0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,7 };
        w += enc_dns_name(w, "shard1.h18.test");
        *w++ = 0; *w++ = 28; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 90;
        *w++ = 0; *w++ = 16;
        memcpy(w, ip6, 16); w += 16;
    }
    /* Additional 3: EDNS0 OPT pseudo-RR (root ".", type 41, class=4096, TTL=0, rdlen=0) */
    {
        *w++ = 0;
        *w++ = 0; *w++ = 41;
        *w++ = 0x10; *w++ = 0x00;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 0;
        *w++ = 0; *w++ = 0;
    }
    return (int)(w - rep);
}

struct udp_dns_ctx {
    SOCKET sock;
    volatile LONG queries;
    volatile LONG saw_edns0;
    volatile LONG stop;
    int is_v6;
};

static DWORD WINAPI udp_dns_thread(void *arg)
{
    struct udp_dns_ctx *c = (struct udp_dns_ctx *)arg;
    BYTE req[1024], rep[1500];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        struct sockaddr_storage from;
        int fl = sizeof from;
        int n = recvfrom(c->sock, (char *)req, sizeof req, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) break;
        InterlockedIncrement(&c->queries);
        int edns = 0;
        int rl = build_h18_srv_reply(req, n, rep, sizeof rep, &edns);
        if (edns) InterlockedIncrement(&c->saw_edns0);
        if (rl > 0) sendto(c->sock, (const char *)rep, rl, 0, (struct sockaddr *)&from, fl);
    }
    return 0;
}

struct tcp_dns_ctx {
    SOCKET listen_sock;
    volatile LONG conns;
    volatile LONG saw_edns0;
    volatile LONG stop;
};

static DWORD WINAPI tcp_dns_thread(void *arg)
{
    struct tcp_dns_ctx *c = (struct tcp_dns_ctx *)arg;
    BYTE req[1024], rep[1500];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        SOCKET cl = accept(c->listen_sock, NULL, NULL);
        if (cl == INVALID_SOCKET) break;
        InterlockedIncrement(&c->conns);
        BYTE lbuf[2];
        int r = recv(cl, (char *)lbuf, 2, MSG_WAITALL);
        if (r == 2) {
            int qlen = (lbuf[0] << 8) | lbuf[1];
            if (qlen >= 12 && qlen <= (int)sizeof req) {
                r = recv(cl, (char *)req, qlen, MSG_WAITALL);
                if (r == qlen) {
                    int edns = 0;
                    int rl = build_h18_srv_reply(req, qlen, rep + 2, (int)sizeof(rep) - 2, &edns);
                    if (edns) InterlockedIncrement(&c->saw_edns0);
                    if (rl > 0) {
                        rep[0] = (BYTE)(rl >> 8);
                        rep[1] = (BYTE)(rl & 0xFF);
                        send(cl, (const char *)rep, rl + 2, 0);
                    }
                }
            }
        }
        closesocket(cl);
    }
    return 0;
}

static void verify_h18_srv_records(DNS_RECORDW *rec, const char *label)
{
    int got_srv = 0, got_txt = 0, got_ns = 0, got_a = 0, got_aaaa = 0, got_opt = 0;
    for (DNS_RECORDW *r = rec; r; r = r->pNext) {
        DWORD sec = r->Flags.S.Section;
        if (r->wType == DNS_TYPE_SRV && sec == DnsSectionAnswer) {
            if (r->Data.SRV.wPort == 7777 && r->Data.SRV.wPriority == 10 &&
                r->Data.SRV.pNameTarget && !_wcsicmp(r->Data.SRV.pNameTarget, L"shard1.h18.test"))
                got_srv++;
        } else if (r->wType == DNS_TYPE_TEXT && sec == DnsSectionAnswer) {
            if (r->Data.TXT.dwStringCount == 3) got_txt++;
        } else if (r->wType == DNS_TYPE_NS && sec == DnsSectionAuthority) {
            if (r->Data.NS.pNameHost && !_wcsicmp(r->Data.NS.pNameHost, L"ns1.h18.test"))
                got_ns++;
        } else if (r->wType == DNS_TYPE_A && sec == 3 /* DnsSectionAdditional */) {
            DWORD want = inet_addr("198.51.100.7");
            if (r->Data.A.IpAddress == want) got_a++;
        } else if (r->wType == DNS_TYPE_AAAA && sec == 3 /* DnsSectionAdditional */) {
            static const BYTE ip6[16] = { 0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,7 };
            if (!memcmp(&r->Data.AAAA.Ip6Address, ip6, 16)) got_aaaa++;
        } else if (r->wType == 41) {
            got_opt++;
        }
    }
    CHECK(got_srv == 1 && got_txt == 1 && got_ns == 1 && got_a == 1 && got_aaaa == 1 && got_opt == 0,
          "H18D-5 %s: srv=%d txt=%d ns(sec2)=%d a(sec3)=%d aaaa(sec3)=%d opt=%d",
          label, got_srv, got_txt, got_ns, got_a, got_aaaa, got_opt);
}

struct async_dns_ctx {
    HANDLE done;
    LONG status;
    DNS_RECORDW *recs;
};

static VOID WINAPI h18_dns_async_cb(PVOID ctx, PDNS_QUERY_RESULT res)
{
    struct async_dns_ctx *a = (struct async_dns_ctx *)ctx;
    a->status = res->QueryStatus;
    a->recs = (DNS_RECORDW *)res->pQueryRecords;
    SetEvent(a->done);
}

static void test_h18d5_dnsapi(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "load dnsapi.dll");
    if (!hdns) return;
    typedef DNS_STATUS (WINAPI *pfn_DnsQueryW)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *);
    typedef DNS_STATUS (WINAPI *pfn_DnsQueryEx)(H18_DNS_QUERY_REQUEST *, PDNS_QUERY_RESULT, PVOID);
    typedef void (WINAPI *pfn_DnsRecordListFree)(PDNS_RECORD, DNS_FREE_TYPE);
    pfn_DnsQueryW pQ = (pfn_DnsQueryW)(void *)GetProcAddress(hdns, "DnsQuery_W");
    pfn_DnsQueryEx pQEx = (pfn_DnsQueryEx)(void *)GetProcAddress(hdns, "DnsQueryEx");
    pfn_DnsRecordListFree pFree = (pfn_DnsRecordListFree)(void *)GetProcAddress(hdns, "DnsRecordListFree");
    CHECK(pQ && pQEx && pFree, "dnsapi query exports");
    if (!pQ || !pQEx || !pFree) return;

    /* Make sure TITANIA_TEST_DNS_SERVER is NOT set for pDnsServerList tests */
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", NULL);

    /* 5a: Loopback IPv4 UDP server passed via DnsQueryEx pDnsServerList (tests EDNS0 >512B + sec 1/2/3 + custom server) */
    {
        struct udp_dns_ctx ctx = { INVALID_SOCKET, 0, 0, 0, 0 };
        ctx.sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof sa;
        CHECK(ctx.sock != INVALID_SOCKET && bind(ctx.sock, (struct sockaddr *)&sa, sizeof sa) == 0 &&
              getsockname(ctx.sock, (struct sockaddr *)&sa, &sl) == 0, "5a bind udp4");
        HANDLE th = CreateThread(NULL, 0, udp_dns_thread, &ctx, 0, NULL);

        H18_DNS_ADDR_ARRAY srv;
        memset(&srv, 0, sizeof srv);
        srv.MaxCount = 1; srv.AddrCount = 1; srv.Family = AF_INET;
        memcpy(srv.AddrArray[0].MaxSa, &sa, sizeof sa);

        H18_DNS_QUERY_REQUEST req;
        DNS_QUERY_RESULT res;
        memset(&req, 0, sizeof req);
        memset(&res, 0, sizeof res);
        req.Version = 1;
        req.QueryName = L"_game._udp.h18.test";
        req.QueryType = DNS_TYPE_SRV;
        req.QueryOptions = DNS_QUERY_BYPASS_CACHE;
        req.pDnsServerList = &srv;
        res.Version = 1;

        DNS_STATUS st = pQEx(&req, &res, NULL);
        CHECK(st == 0 && res.pQueryRecords != NULL, "H18D-5 5a DnsQueryEx(pDnsServerList IPv4) st=%ld", (long)st);
        CHECK(ctx.queries >= 1 && ctx.saw_edns0 >= 1,
              "H18D-5 5a server hit + EDNS0 OPT sent: queries=%ld edns0=%ld", (long)ctx.queries, (long)ctx.saw_edns0);
        if (res.pQueryRecords) {
            verify_h18_srv_records((DNS_RECORDW *)res.pQueryRecords, "5a-udp4");
            pFree(res.pQueryRecords, DnsFreeRecordList);
        }

        /* 5a-async: async DnsQueryEx snapshots pDnsServerList before returning pending */
        H18_DNS_ADDR_ARRAY *dyn_srv = (H18_DNS_ADDR_ARRAY *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        memcpy(dyn_srv, &srv, sizeof srv);
        struct async_dns_ctx actx = { CreateEventA(NULL, TRUE, FALSE, NULL), -1, NULL };
        memset(&res, 0, sizeof res);
        res.Version = 1;
        req.pDnsServerList = dyn_srv;
        req.pQueryCompletionCallback = h18_dns_async_cb;
        req.pQueryContext = &actx;
        st = pQEx(&req, &res, NULL);
        /* Immediately wipe & free caller's server list while async query runs */
        memset(dyn_srv, 0xCC, sizeof srv);
        VirtualFree(dyn_srv, 0, MEM_RELEASE);
        CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "H18D-5 5a-async st=%ld", (long)st);
        CHECK(WaitForSingleObject(actx.done, 3000) == WAIT_OBJECT_0, "H18D-5 5a-async wait");
        CHECK(actx.status == 0 && actx.recs != NULL, "H18D-5 5a-async cb status=%ld", (long)actx.status);
        if (actx.recs) {
            verify_h18_srv_records(actx.recs, "5a-async");
            pFree((PDNS_RECORD)actx.recs, DnsFreeRecordList);
        }
        CloseHandle(actx.done);

        InterlockedExchange(&ctx.stop, 1);
        closesocket(ctx.sock);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    }

    /* 5b: Loopback IPv6 UDP server via DnsQueryEx pDnsServerList */
    {
        struct udp_dns_ctx ctx = { INVALID_SOCKET, 0, 0, 0, 1 };
        ctx.sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (ctx.sock != INVALID_SOCKET) {
            struct sockaddr_in6 sa6;
            memset(&sa6, 0, sizeof sa6);
            sa6.sin6_family = AF_INET6;
            sa6.sin6_addr.s6_addr[15] = 1; /* ::1 */
            int sl = sizeof sa6;
            if (bind(ctx.sock, (struct sockaddr *)&sa6, sizeof sa6) == 0 &&
                getsockname(ctx.sock, (struct sockaddr *)&sa6, &sl) == 0) {
                HANDLE th = CreateThread(NULL, 0, udp_dns_thread, &ctx, 0, NULL);
                H18_DNS_ADDR_ARRAY srv;
                memset(&srv, 0, sizeof srv);
                srv.MaxCount = 1; srv.AddrCount = 1; srv.Family = AF_INET6;
                memcpy(srv.AddrArray[0].MaxSa, &sa6, sizeof sa6);

                H18_DNS_QUERY_REQUEST req;
                DNS_QUERY_RESULT res;
                memset(&req, 0, sizeof req);
                memset(&res, 0, sizeof res);
                req.Version = 1;
                req.QueryName = L"_game._udp.h18.test";
                req.QueryType = DNS_TYPE_SRV;
                req.QueryOptions = DNS_QUERY_BYPASS_CACHE;
                req.pDnsServerList = &srv;
                res.Version = 1;

                DNS_STATUS st = pQEx(&req, &res, NULL);
                CHECK(st == 0 && res.pQueryRecords != NULL && ctx.queries >= 1,
                      "H18D-5 5b DnsQueryEx(pDnsServerList IPv6) st=%ld queries=%ld", (long)st, (long)ctx.queries);
                if (res.pQueryRecords) {
                    verify_h18_srv_records((DNS_RECORDW *)res.pQueryRecords, "5b-udp6");
                    pFree(res.pQueryRecords, DnsFreeRecordList);
                }
                InterlockedExchange(&ctx.stop, 1);
                closesocket(ctx.sock);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            } else {
                closesocket(ctx.sock);
            }
        }
    }

    /* 5c: DNS_QUERY_USE_TCP_ONLY (0x2) over TCP loopback listener via pDnsServerList AND DnsQuery_W + TITANIA_TEST_DNS_SERVER */
    {
        struct tcp_dns_ctx ctx = { INVALID_SOCKET, 0, 0, 0 };
        ctx.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof sa;
        CHECK(ctx.listen_sock != INVALID_SOCKET && bind(ctx.listen_sock, (struct sockaddr *)&sa, sizeof sa) == 0 &&
              listen(ctx.listen_sock, 4) == 0 && getsockname(ctx.listen_sock, (struct sockaddr *)&sa, &sl) == 0,
              "5c bind/listen tcp");
        HANDLE th = CreateThread(NULL, 0, tcp_dns_thread, &ctx, 0, NULL);

        H18_DNS_ADDR_ARRAY srv;
        memset(&srv, 0, sizeof srv);
        srv.MaxCount = 1; srv.AddrCount = 1; srv.Family = AF_INET;
        memcpy(srv.AddrArray[0].MaxSa, &sa, sizeof sa);

        H18_DNS_QUERY_REQUEST req;
        DNS_QUERY_RESULT res;
        memset(&req, 0, sizeof req);
        memset(&res, 0, sizeof res);
        req.Version = 1;
        req.QueryName = L"_game._udp.h18.test";
        req.QueryType = DNS_TYPE_SRV;
        req.QueryOptions = DNS_QUERY_USE_TCP_ONLY | DNS_QUERY_BYPASS_CACHE;
        req.pDnsServerList = &srv;
        res.Version = 1;

        DNS_STATUS st = pQEx(&req, &res, NULL);
        CHECK(st == 0 && res.pQueryRecords != NULL && ctx.conns >= 1,
              "H18D-5 5c DnsQueryEx(TCP_ONLY) st=%ld conns=%ld", (long)st, (long)ctx.conns);
        if (res.pQueryRecords) {
            verify_h18_srv_records((DNS_RECORDW *)res.pQueryRecords, "5c-tcp-ex");
            pFree(res.pQueryRecords, DnsFreeRecordList);
        }

        /* Also test DnsQuery_W with DNS_QUERY_USE_TCP_ONLY via TITANIA_TEST_DNS_SERVER */
        char env_srv[64];
        snprintf(env_srv, sizeof env_srv, "127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));
        SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", env_srv);
        PDNS_RECORD rec = NULL;
        st = pQ(L"_game._udp.h18.test", DNS_TYPE_SRV, DNS_QUERY_USE_TCP_ONLY | DNS_QUERY_BYPASS_CACHE, NULL, &rec, NULL);
        SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", NULL);
        CHECK(st == 0 && rec != NULL && ctx.conns >= 2,
              "H18D-5 5c DnsQuery_W(TCP_ONLY) st=%ld conns=%ld", (long)st, (long)ctx.conns);
        if (rec) {
            verify_h18_srv_records((DNS_RECORDW *)rec, "5c-tcp-w");
            pFree(rec, DnsFreeRecordList);
        }

        /* Bad pExtra pointer rejected safely */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        rec = NULL;
        st = pQ(L"bad.h18.test", DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE, noacc, &rec, NULL);
        CHECK(st == ERROR_INVALID_PARAMETER, "H18D-5 5c bad pExtra st=%ld", (long)st);
        VirtualFree(noacc, 0, MEM_RELEASE);

        InterlockedExchange(&ctx.stop, 1);
        closesocket(ctx.listen_sock);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    }
}

/* ================================================================== H18D-10: dnsapi artificial caps removed */

typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} H18_DNS_SVC_INST;

typedef struct {
    void *User; ULONG UserLength;
    void *Domain; ULONG DomainLength;
    void *Password; ULONG PasswordLength;
    ULONG Flags;
} H18_AUTH_ID;

static void test_h18d10_dnsapi_caps(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    if (!hdns) return;
    typedef char *(WINAPI *pfn_CreateStrCopy)(const char *, DWORD);
    typedef DWORD (WINAPI *pfn_GetBufLen)(const void *, DWORD, int, int);
    typedef DWORD (WINAPI *pfn_CopyStrEx)(void *, const void *, DWORD, int, int);
    typedef void *(WINAPI *pfn_StrCopyAllocEx)(const void *, DWORD, int, int);
    typedef void (WINAPI *pfn_ApiFree)(void *);
    typedef DNS_STATUS (WINAPI *pfn_AcqCtxW)(DWORD, void *, HANDLE *);
    typedef void (WINAPI *pfn_RelCtx)(HANDLE);
    typedef H18_DNS_SVC_INST *(WINAPI *pfn_SvcConstruct)(const WCHAR *, const WCHAR *, const DWORD *, const void *, WORD, WORD, WORD, DWORD, const WCHAR **, const WCHAR **);
    typedef H18_DNS_SVC_INST *(WINAPI *pfn_SvcCopy)(H18_DNS_SVC_INST *);
    typedef void (WINAPI *pfn_SvcFree)(H18_DNS_SVC_INST *);
    typedef H18_DNS_ADDR_ARRAY *(WINAPI *pfn_AddrCreate)(DWORD);
    typedef DWORD (WINAPI *pfn_SetCfgVal)(DWORD, const WCHAR *, const BYTE *, DWORD, DWORD);
    typedef DWORD (WINAPI *pfn_SetWkProp)(const WCHAR *, DWORD, const void *, DWORD);
    typedef DWORD (WINAPI *pfn_SetRetry)(DWORD, const DWORD *, void *, void *, void *, void *);
    typedef DWORD (WINAPI *pfn_ResetRetry)(void *, void *, void *, void *);
    typedef DNS_RECORDW *(WINAPI *pfn_Detach)(DNS_RECORDW *);

    pfn_CreateStrCopy pCreateStr = (pfn_CreateStrCopy)(void *)GetProcAddress(hdns, "DnsCreateStringCopy");
    pfn_GetBufLen pBufLen = (pfn_GetBufLen)(void *)GetProcAddress(hdns, "DnsGetBufferLengthForStringCopy");
    pfn_CopyStrEx pCopyStr = (pfn_CopyStrEx)(void *)GetProcAddress(hdns, "DnsCopyStringEx");
    pfn_StrCopyAllocEx pAllocStr = (pfn_StrCopyAllocEx)(void *)GetProcAddress(hdns, "DnsStringCopyAllocateEx");
    pfn_ApiFree pApiFree = (pfn_ApiFree)(void *)GetProcAddress(hdns, "DnsApiFree");
    pfn_AcqCtxW pAcqCtx = (pfn_AcqCtxW)(void *)GetProcAddress(hdns, "DnsAcquireContextHandle_W");
    pfn_RelCtx pRelCtx = (pfn_RelCtx)(void *)GetProcAddress(hdns, "DnsReleaseContextHandle");
    pfn_SvcConstruct pSvcNew = (pfn_SvcConstruct)(void *)GetProcAddress(hdns, "DnsServiceConstructInstance");
    pfn_SvcCopy pSvcCopy = (pfn_SvcCopy)(void *)GetProcAddress(hdns, "DnsServiceCopyInstance");
    pfn_SvcFree pSvcFree = (pfn_SvcFree)(void *)GetProcAddress(hdns, "DnsServiceFreeInstance");
    pfn_AddrCreate pAddrCreate = (pfn_AddrCreate)(void *)GetProcAddress(hdns, "DnsAddrArrayCreate");
    pfn_SetCfgVal pSetCfgVal = (pfn_SetCfgVal)(void *)GetProcAddress(hdns, "DnsSetConfigValue");
    pfn_SetWkProp pSetWkProp = (pfn_SetWkProp)(void *)GetProcAddress(hdns, "DnsSetWellKnownServerProperty");
    pfn_SetRetry pSetRetry = (pfn_SetRetry)(void *)GetProcAddress(hdns, "DnsSetQueryRetryTimeouts");
    pfn_ResetRetry pResetRetry = (pfn_ResetRetry)(void *)GetProcAddress(hdns, "DnsResetQueryRetryTimeouts");
    pfn_Detach pDetach = (pfn_Detach)(void *)GetProcAddress(hdns, "DnsRecordSetDetach");

    /* 10a: >65536-char strings in DnsCreateStringCopy / DnsGetBufferLengthForStringCopy / DnsCopyStringEx / DnsStringCopyAllocateEx */
    const DWORD big_n = 70000;
    char *big_a = (char *)malloc(big_n + 1);
    WCHAR *big_w = (WCHAR *)malloc((big_n + 1) * sizeof(WCHAR));
    CHECK(big_a && big_w, "alloc big strings");
    if (big_a && big_w) {
        memset(big_a, 'x', big_n); big_a[big_n] = 0;
        for (DWORD i = 0; i < big_n; i++) big_w[i] = L'y';
        big_w[big_n] = 0;

        if (pCreateStr && pApiFree) {
            char *cp = pCreateStr(big_a, 0);
            CHECK(cp != NULL && strlen(cp) == big_n, "H18D-10 DnsCreateStringCopy(70000, cch=0) cp=%p", (void *)cp);
            if (cp) pApiFree(cp);
            cp = pCreateStr(big_a, big_n);
            CHECK(cp != NULL && strlen(cp) == big_n, "H18D-10 DnsCreateStringCopy(70000, cch=70000) cp=%p", (void *)cp);
            if (cp) pApiFree(cp);
        }
        if (pBufLen && pCopyStr && pAllocStr && pApiFree) {
            DWORD bl = pBufLen(big_w, 0, DnsCharSetUnicode, DnsCharSetUtf8);
            CHECK(bl == big_n + 1, "H18D-10 DnsGetBufferLengthForStringCopy(70000) bl=%lu", (unsigned long)bl);
            char *dst = (char *)malloc(big_n + 1);
            DWORD wr = pCopyStr(dst, big_w, big_n, DnsCharSetUnicode, DnsCharSetUtf8);
            CHECK(wr == big_n && dst[0] == 'y' && dst[big_n - 1] == 'y' && dst[big_n] == 0,
                  "H18D-10 DnsCopyStringEx(70000) wr=%lu", (unsigned long)wr);
            free(dst);
            char *al = (char *)pAllocStr(big_w, 0, DnsCharSetUnicode, DnsCharSetUtf8);
            CHECK(al != NULL && strlen(al) == big_n, "H18D-10 DnsStringCopyAllocateEx(70000) al=%p", (void *)al);
            if (al) pApiFree(al);
        }

        /* 10b: DnsAcquireContextHandle_W with >65536-WCHAR cred */
        if (pAcqCtx && pRelCtx) {
            H18_AUTH_ID id = { big_w, big_n, L"dom", 3, L"pw", 2, 2 /* SEC_WINNT_AUTH_IDENTITY_UNICODE */ };
            HANDLE ctx = NULL;
            DNS_STATUS st = pAcqCtx(0, &id, &ctx);
            CHECK(st == 0 && ctx != NULL, "H18D-10 DnsAcquireContextHandle_W(70000) st=%ld", (long)st);
            if (ctx) pRelCtx(ctx);
        }
    }
    free(big_a);
    free(big_w);

    /* 10c: DnsServiceConstructInstance + DnsServiceCopyInstance with >4096 properties (4100) */
    if (pSvcNew && pSvcCopy && pSvcFree) {
        const DWORD nprops = 4100;
        const WCHAR **ks = (const WCHAR **)malloc(nprops * sizeof(WCHAR *));
        const WCHAR **vs = (const WCHAR **)malloc(nprops * sizeof(WCHAR *));
        for (DWORD i = 0; i < nprops; i++) { ks[i] = L"k"; vs[i] = L"v"; }
        H18_DNS_SVC_INST *inst = pSvcNew(L"svc._http._tcp.local", L"host.local", NULL, NULL, 80, 0, 0, nprops, ks, vs);
        CHECK(inst != NULL && inst->dwPropertyCount == nprops, "H18D-10 DnsServiceConstructInstance(4100) inst=%p", (void *)inst);
        if (inst) {
            H18_DNS_SVC_INST *cp = pSvcCopy(inst);
            CHECK(cp != NULL && cp->dwPropertyCount == nprops, "H18D-10 DnsServiceCopyInstance(4100) cp=%p", (void *)cp);
            if (cp) pSvcFree(cp);
            pSvcFree(inst);
        }
        free(ks);
        free(vs);
    }

    /* 10d: DnsAddrArrayCreate(5000) (>4096) */
    if (pAddrCreate && pApiFree) {
        H18_DNS_ADDR_ARRAY *arr = pAddrCreate(5000);
        CHECK(arr != NULL && arr->MaxCount == 5000, "H18D-10 DnsAddrArrayCreate(5000) arr=%p", (void *)arr);
        if (arr) pApiFree(arr);
    }

    /* 10e: DnsSetConfigValue & DnsSetWellKnownServerProperty with >65536 bytes (70000) */
    {
        const DWORD blen = 70000;
        BYTE *blob = (BYTE *)calloc(1, blen);
        if (pSetCfgVal) {
            DWORD st = pSetCfgVal(9991, L"eth0", blob, blen, 0);
            CHECK(st == 0, "H18D-10 DnsSetConfigValue(70000) st=%lu", (unsigned long)st);
            pSetCfgVal(9991, L"eth0", NULL, 0, 0);
        }
        if (pSetWkProp) {
            DWORD st = pSetWkProp(L"1.1.1.1", 1, blob, blen);
            CHECK(st == 0, "H18D-10 DnsSetWellKnownServerProperty(70000) st=%lu", (unsigned long)st);
        }
        free(blob);
    }

    /* 10f: DnsSetQueryRetryTimeouts with >32 entries (40) */
    if (pSetRetry && pResetRetry) {
        DWORD to[40];
        for (int i = 0; i < 40; i++) to[i] = 1;
        DWORD st = pSetRetry(40, to, NULL, NULL, NULL, NULL);
        CHECK(st == 0, "H18D-10 DnsSetQueryRetryTimeouts(40) st=%lu", (unsigned long)st);
        pResetRetry(NULL, NULL, NULL, NULL);
    }

    /* 10g: DnsRecordSetDetach on a 66000-node list (>65536) */
    if (pDetach) {
        const size_t n = 66000;
        DNS_RECORDW *nodes = (DNS_RECORDW *)calloc(n, sizeof(DNS_RECORDW));
        for (size_t i = 0; i + 1 < n; i++) nodes[i].pNext = &nodes[i + 1];
        DNS_RECORDW *last = pDetach(&nodes[0]);
        CHECK(last == &nodes[n - 1] && nodes[n - 2].pNext == NULL,
              "H18D-10 DnsRecordSetDetach(66000) last=%p want=%p", (void *)last, (void *)&nodes[n - 1]);
        free(nodes);
    }
}

/* ================================================================== H18D-8: IcmpSendEcho POLLERR without RECVERR */

static void test_h18d8_icmp_pollerr(void)
{
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE, "IcmpCreateFile");
    if (h == INVALID_HANDLE_VALUE) return;

    char req[16] = "h18-icmp-test";
    BYTE reply[sizeof(ICMP_ECHO_REPLY) + 64];

    /* Normal loopback echo still works */
    memset(reply, 0, sizeof reply);
    DWORD n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1000);
    if (n == 0 && GetLastError() == ERROR_ACCESS_DENIED) {
        printf("NOTE: unprivileged ICMP not enabled, skipping loopback echo\n");
    } else {
        CHECK(n == 1 && ((ICMP_ECHO_REPLY *)reply)->Status == IP_SUCCESS,
              "H18D-8 loopback IcmpSendEcho n=%lu gle=%lu st=%lu",
              (unsigned long)n, (unsigned long)GetLastError(), (unsigned long)((ICMP_ECHO_REPLY *)reply)->Status);

        /* With TITANIA_TEST_ICMP_FORCE_POLLERR=1 (under TITANIA_TEST_HOOKS=1): inject POLLERR with empty ERRQUEUE.
         * Buggy runtime spins 100% CPU for the full 1500ms timeout; fixed runtime drains SO_ERROR and breaks at once. */
        SetEnvironmentVariableA("TITANIA_TEST_ICMP_FORCE_POLLERR", "1");
        ULONGLONG t0 = GetTickCount64();
        memset(reply, 0, sizeof reply);
        n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1500);
        ULONGLONG dt = GetTickCount64() - t0;
        SetEnvironmentVariableA("TITANIA_TEST_ICMP_FORCE_POLLERR", NULL);
        CHECK(n == 0 && dt < 500,
              "H18D-8 POLLERR without RECVERR must exit promptly without spinning: n=%lu dt=%llu ms gle=%lu",
              (unsigned long)n, (unsigned long long)dt, (unsigned long)GetLastError());

        /* R1 #1: async IcmpSendEcho2 runs do_echo() on a TEB-less pthread; must not SIGSEGV under TITANIA_TEST_HOOKS=1
         * both with TITANIA_TEST_ICMP_FORCE_POLLERR unset and set */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "H18D-8 async event");
        if (ev) {
            memset(reply, 0, sizeof reply);
            SetEnvironmentVariableA("TITANIA_TEST_ICMP_FORCE_POLLERR", NULL);
            DWORD r2 = IcmpSendEcho2(h, ev, NULL, NULL, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1000);
            DWORD gle2 = GetLastError();
            CHECK(r2 == 0 && gle2 == ERROR_IO_PENDING, "H18D-8 R1#1 async unset IcmpSendEcho2 r2=%lu gle=%lu", (unsigned long)r2, (unsigned long)gle2);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H18D-8 R1#1 async unset wait");
            CHECK(IcmpParseReplies(reply, sizeof reply) == 1 && ((ICMP_ECHO_REPLY *)reply)->Status == IP_SUCCESS,
                  "H18D-8 R1#1 async unset reply st=%lu", (unsigned long)((ICMP_ECHO_REPLY *)reply)->Status);

            ResetEvent(ev);
            memset(reply, 0, sizeof reply);
            SetEnvironmentVariableA("TITANIA_TEST_ICMP_FORCE_POLLERR", "1");
            t0 = GetTickCount64();
            r2 = IcmpSendEcho2(h, ev, NULL, NULL, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1500);
            gle2 = GetLastError();
            CHECK(r2 == 0 && gle2 == ERROR_IO_PENDING, "H18D-8 R1#1 async set IcmpSendEcho2 r2=%lu gle=%lu", (unsigned long)r2, (unsigned long)gle2);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H18D-8 R1#1 async set wait");
            dt = GetTickCount64() - t0;
            SetEnvironmentVariableA("TITANIA_TEST_ICMP_FORCE_POLLERR", NULL);
            CHECK(dt < 500 && IcmpParseReplies(reply, sizeof reply) == 0,
                  "H18D-8 R1#1 async POLLERR prompt exit dt=%llu ms", (unsigned long long)dt);
            CloseHandle(ev);
        }
    }
    IcmpCloseHandle(h);
}

/* ================================================================== H18D-6: ipv6_out_of_reach (invoked under unshare -Urnm) */

static int run_ipv6_reach_mode(const char *mode)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int rc = getaddrinfo("h18-dual.example", "80", &hints, &res);
    int has4 = 0, has6 = 0;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        if (a->ai_family == AF_INET) has4++;
        else if (a->ai_family == AF_INET6) has6++;
    }
    if (res) freeaddrinfo(res);

    int expect_v6 = (strcmp(mode, "with_route") == 0) ? 1 : 0;
    CHECK(rc == 0 && has4 >= 1 && (has6 > 0) == expect_v6,
          "H18D-6 mode=%s h18-dual.example: rc=%d has4=%d has6=%d (want v6=%d)",
          mode, rc, has4, has6, expect_v6);

    /* Explicit AF_INET6 lookup of dual-stack host: WSANO_DATA when IPv6 out of reach, 0 when reachable */
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_STREAM;
    res = NULL;
    rc = getaddrinfo("h18-dual.example", "80", &hints, &res);
    if (expect_v6) {
        CHECK(rc == 0 && res != NULL, "H18D-6 mode=%s AF_INET6 expected 0 got %d", mode, rc);
    } else {
        CHECK(rc == WSANO_DATA && res == NULL, "H18D-6 mode=%s AF_INET6 expected WSANO_DATA got %d", mode, rc);
    }
    if (res) freeaddrinfo(res);

    /* ULA target peer (fd12:3456::55) must NOT be dropped as unreachable global IPv6 */
    res = NULL;
    rc = getaddrinfo("h18-ula.example", "80", &hints, &res);
    CHECK(rc == 0 && res != NULL, "H18D-6 mode=%s ULA peer h18-ula.example rc=%d", mode, rc);
    if (res) freeaddrinfo(res);

    if (g_fails == 0) printf("H18D-6 %s OK\n", mode);
    return g_fails != 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc >= 2) {
        if (strcmp(argv[1], "tp_fence") == 0) return child_tp_fence();
        if (strcmp(argv[1], "tp_detach") == 0) return child_tp_detach();
        if (strcmp(argv[1], "tp_rearm_dead") == 0) return child_tp_rearm_dead();
        if (strcmp(argv[1], "ipv6_reach") == 0 && argc >= 3) {
            int r = run_ipv6_reach_mode(argv[2]);
            WSACleanup();
            return r;
        }
    }

    test_h18d3_threadpool();
    test_h18d4_winrt_net_indexof();
    test_h18d5_dnsapi();
    test_h18d10_dnsapi_caps();
    test_h18d8_icmp_pollerr();

    WSACleanup();
    if (g_fails == 0) {
        printf("TEST_H18_NETTP_1440 OK\n");
        return 0;
    }
    printf("TEST_H18_NETTP_1440 FAILED: %d\n", g_fails);
    return 1;
}
