/*
 * Focused regression tests for Bug Hunt 55 P1/P2 (d3dkmt, ws2_32_dns, xinput, sync):
 *   - H55-PRF-04 (src/d3dkmt.cpp): WINAPI kmt_destroy_mutex_handle & vblank_args,
 *     zero BB0 XMM6-15 spills on D3DKMT{Create,Open}KeyedMutex(2) & kmt_get_scanline_slow.
 *   - H55-PRF-05 + H55-PRF-10 (src/ws2_32_dns.cpp): WINAPI getaddrinfo_core/getaddrinfow_core/ai_free_list,
 *     O(1) swap-and-pop on async_pending & gai_pending.
 *   - H55-PRF-10 (src/xinput.cpp): O(1) swap-and-pop on xi.pads with arrival-order id tie-breaking on slot promotion.
 *   - H55-PRF-10 (src/sync.cpp): O(1) swap-and-pop on fls_runs with monotonic seq preserving per-thread LIFO
 *     under concurrent thread completion + reentrant DeleteFiber callbacks and ExitThread(all=true) cleanup.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static __attribute__((noinline)) void load_xmm6_15(const xmm128_t v[10])
{
    __asm__ __volatile__(
        "movups 0x00(%0), %%xmm6\n\t"
        "movups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\t"
        "movups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\t"
        "movups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\t"
        "movups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\t"
        "movups 0x90(%0), %%xmm15\n\t"
        : : "r"(v) : "memory");
}
static __attribute__((noinline)) void save_xmm6_15(xmm128_t v[10])
{
    __asm__ __volatile__(
        "movups %%xmm6,  0x00(%0)\n\t"
        "movups %%xmm7,  0x10(%0)\n\t"
        "movups %%xmm8,  0x20(%0)\n\t"
        "movups %%xmm9,  0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\t"
        "movups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\t"
        "movups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\t"
        "movups %%xmm15, 0x90(%0)\n\t"
        : : "r"(v) : "memory");
}
static void check_xmm_saved(const char *tag, const xmm128_t want[10], const xmm128_t got[10])
{
    for (int i = 0; i < 10; i++) {
        if (want[i].lo != got[i].lo || want[i].hi != got[i].hi) {
            fprintf(stderr, "FAIL: %s clobbered xmm%d (%016llx:%016llx != %016llx:%016llx)\n",
                    tag, 6 + i,
                    (unsigned long long)got[i].hi, (unsigned long long)got[i].lo,
                    (unsigned long long)want[i].hi, (unsigned long long)want[i].lo);
            g_fail++;
            break;
        }
    }
}
static const xmm128_t g_xmm_pat[10] = {
    { 0x1111111111111111ULL, 0xAAAAAAAAAAAAAAAAULL },
    { 0x2222222222222222ULL, 0xBBBBBBBBBBBBBBBBULL },
    { 0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL },
    { 0x4444444444444444ULL, 0xDDDDDDDDDDDDDDDDULL },
    { 0x5555555555555555ULL, 0xEEEEEEEEEEEEEEEEULL },
    { 0x6666666666666666ULL, 0x123456789ABCDEF0ULL },
    { 0x7777777777777777ULL, 0x0FEDCBA987654321ULL },
    { 0x8888888888888888ULL, 0xCAFEBABEDEADBEEFULL },
    { 0x9999999999999999ULL, 0xFEEDFACEBADC0FFEULL },
    { 0x0123456789ABCDEFULL, 0x5A5A5A5AA5A5A5A5ULL },
};
#define XMM_BEGIN() load_xmm6_15(g_xmm_pat)
#define XMM_END(tag) do { xmm128_t xmm_out_[10]; save_xmm6_15(xmm_out_); check_xmm_saved((tag), g_xmm_pat, xmm_out_); } while (0)
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

/* ---- 1. H55-PRF-04: D3DKMT KeyedMutex(2) & GetScanLine ---- */
typedef LONG NTSTATUS_;
#define ST_SUCCESS_ 0
#define ST_INVALID_PARAM_ ((NTSTATUS_)0xC000000DL)

typedef struct { UINT64 InitialValue; UINT hSharedHandle; UINT hKeyedMutex; } KMT_CKM_;
typedef struct {
    UINT64 InitialValue; UINT hSharedHandle; UINT hKeyedMutex;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; UINT Flags;
} KMT_CKM2_;
typedef struct { UINT hSharedHandle; UINT hKeyedMutex; } KMT_OKM_;
typedef struct {
    UINT hSharedHandle; UINT hKeyedMutex;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
} KMT_OKM2_;
typedef struct { UINT hKeyedMutex; } KMT_DKM_;
typedef struct { UINT hAdapter; UINT VidPnSourceId; BOOL InVerticalBlank; UINT ScanLine; } KMT_GSL_;

typedef NTSTATUS_ (WINAPI *PFN_KMT)(void *);

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32.dll");
    if (!gdi) return;

    PFN_KMT pCreate1 = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex");
    PFN_KMT pCreate2 = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    PFN_KMT pOpen1   = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex");
    PFN_KMT pOpen2   = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex2");
    PFN_KMT pDestroy = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    PFN_KMT pScan    = (PFN_KMT)(void *)GetProcAddress(gdi, "D3DKMTGetScanLine");
    CHECK(pCreate1 && pCreate2 && pOpen1 && pOpen2 && pDestroy && pScan, "D3DKMT exports");
    if (!pCreate1 || !pCreate2 || !pOpen1 || !pOpen2 || !pDestroy || !pScan) return;

    /* CreateKeyedMutex + OpenKeyedMutex + DestroyKeyedMutex + XMM preservation */
    KMT_CKM_ c1 = { 42, 0, 0 };
    NTSTATUS_ st;
    XMM_BEGIN();
    st = pCreate1(&c1);
    XMM_END("D3DKMTCreateKeyedMutex");
    CHECK(st == ST_SUCCESS_ && c1.hKeyedMutex != 0 && c1.hSharedHandle != 0,
          "CreateKeyedMutex st=%#lx h=%u sh=%u", (unsigned long)st, c1.hKeyedMutex, c1.hSharedHandle);

    KMT_OKM_ o1 = { c1.hSharedHandle, 0 };
    XMM_BEGIN();
    st = pOpen1(&o1);
    XMM_END("D3DKMTOpenKeyedMutex");
    CHECK(st == ST_SUCCESS_ && o1.hKeyedMutex != 0 && o1.hKeyedMutex != c1.hKeyedMutex,
          "OpenKeyedMutex st=%#lx h=%u", (unsigned long)st, o1.hKeyedMutex);

    KMT_DKM_ d1 = { o1.hKeyedMutex };
    XMM_BEGIN();
    st = pDestroy(&d1);
    XMM_END("D3DKMTDestroyKeyedMutex(open)");
    CHECK(st == ST_SUCCESS_, "DestroyKeyedMutex(open) st=%#lx", (unsigned long)st);

    /* Double-destroy must fail with STATUS_INVALID_PARAMETER */
    st = pDestroy(&d1);
    CHECK(st == ST_INVALID_PARAM_, "double DestroyKeyedMutex st=%#lx", (unsigned long)st);

    KMT_DKM_ d0 = { c1.hKeyedMutex };
    st = pDestroy(&d0);
    CHECK(st == ST_SUCCESS_, "DestroyKeyedMutex(orig) st=%#lx", (unsigned long)st);

    /* CreateKeyedMutex2 with private runtime data + OpenKeyedMutex2 + Destroy */
    BYTE priv_in[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    KMT_CKM2_ c2 = { 7, 0, 0, priv_in, sizeof priv_in, 0 };
    XMM_BEGIN();
    st = pCreate2(&c2);
    XMM_END("D3DKMTCreateKeyedMutex2");
    CHECK(st == ST_SUCCESS_ && c2.hKeyedMutex != 0 && c2.hSharedHandle != 0,
          "CreateKeyedMutex2 st=%#lx", (unsigned long)st);

    BYTE priv_out[16] = { 0 };
    KMT_OKM2_ o2 = { c2.hSharedHandle, 0, priv_out, sizeof priv_out };
    XMM_BEGIN();
    st = pOpen2(&o2);
    XMM_END("D3DKMTOpenKeyedMutex2");
    CHECK(st == ST_SUCCESS_ && o2.hKeyedMutex != 0, "OpenKeyedMutex2 st=%#lx", (unsigned long)st);

    KMT_DKM_ d2a = { o2.hKeyedMutex }, d2b = { c2.hKeyedMutex };
    CHECK(pDestroy(&d2a) == ST_SUCCESS_, "destroy o2");
    CHECK(pDestroy(&d2b) == ST_SUCCESS_, "destroy c2");

    /* Invalid adapter -> kmt_get_scanline_slow -> vblank_args */
    KMT_GSL_ gsl = { 0xDEAD0001u, 0, 0, 0 };
    XMM_BEGIN();
    st = pScan(&gsl);
    XMM_END("D3DKMTGetScanLine(invalid)");
    CHECK(st == ST_INVALID_PARAM_, "GetScanLine invalid adapter st=%#lx", (unsigned long)st);
}

/* ---- 2. H55-PRF-05 + H55-PRF-10: ws2_32_dns XMM + async_pending & gai_pending swap-and-pop ---- */
#define WM_TEST_ASYNC (WM_USER + 77)
static volatile LONG g_async_done_cnt = 0;
static volatile LONG g_async_ok_cnt = 0;
static HANDLE g_async_handles[16];
static int g_async_cancelled[16];
static int g_async_seen[16];

static LRESULT CALLBACK async_wnd_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_TEST_ASYNC) {
        HANDLE h = (HANDLE)wp;
        WORD err = HIWORD((DWORD)lp);
        for (int i = 0; i < 16; i++) {
            if (g_async_handles[i] == h) {
                g_async_seen[i]++;
                if (err == 0) InterlockedIncrement(&g_async_ok_cnt);
                InterlockedIncrement(&g_async_done_cnt);
                break;
            }
        }
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

typedef int (WINAPI *PFN_WSAStartup)(WORD, LPWSADATA);
typedef int (WINAPI *PFN_WSACleanup)(void);
typedef int (WINAPI *PFN_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef void (WINAPI *PFN_freeaddrinfo)(struct addrinfo *);
typedef int (WINAPI *PFN_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef void (WINAPI *PFN_FreeAddrInfoW)(PADDRINFOW);
typedef int (WINAPI *PFN_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, struct timeval *, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef void (WINAPI *PFN_FreeAddrInfoExW)(PADDRINFOEXW);
typedef int (WINAPI *PFN_GetAddrInfoExCancel)(LPHANDLE);
typedef HANDLE (WINAPI *PFN_WSAAsyncGetHostByName)(HWND, u_int, const char *, char *, int);
typedef HANDLE (WINAPI *PFN_WSAAsyncGetServByName)(HWND, u_int, const char *, const char *, char *, int);
typedef HANDLE (WINAPI *PFN_WSAAsyncGetProtoByName)(HWND, u_int, const char *, char *, int);
typedef int (WINAPI *PFN_WSACancelAsyncRequest)(HANDLE);

static void test_ws2_dns(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "load ws2_32.dll");
    if (!ws2) return;

    PFN_WSAStartup pStartup = (PFN_WSAStartup)(void *)GetProcAddress(ws2, "WSAStartup");
    PFN_WSACleanup pCleanup = (PFN_WSACleanup)(void *)GetProcAddress(ws2, "WSACleanup");
    PFN_getaddrinfo pGai = (PFN_getaddrinfo)(void *)GetProcAddress(ws2, "getaddrinfo");
    PFN_freeaddrinfo pFree = (PFN_freeaddrinfo)(void *)GetProcAddress(ws2, "freeaddrinfo");
    PFN_GetAddrInfoW pGaiW = (PFN_GetAddrInfoW)(void *)GetProcAddress(ws2, "GetAddrInfoW");
    PFN_FreeAddrInfoW pFreeW = (PFN_FreeAddrInfoW)(void *)GetProcAddress(ws2, "FreeAddrInfoW");
    PFN_GetAddrInfoExW pGaiExW = (PFN_GetAddrInfoExW)(void *)GetProcAddress(ws2, "GetAddrInfoExW");
    PFN_FreeAddrInfoExW pFreeExW = (PFN_FreeAddrInfoExW)(void *)GetProcAddress(ws2, "FreeAddrInfoExW");
    PFN_GetAddrInfoExCancel pGaiCancel = (PFN_GetAddrInfoExCancel)(void *)GetProcAddress(ws2, "GetAddrInfoExCancel");
    PFN_WSAAsyncGetHostByName pAsyncHost = (PFN_WSAAsyncGetHostByName)(void *)GetProcAddress(ws2, "WSAAsyncGetHostByName");
    PFN_WSAAsyncGetServByName pAsyncServ = (PFN_WSAAsyncGetServByName)(void *)GetProcAddress(ws2, "WSAAsyncGetServByName");
    PFN_WSAAsyncGetProtoByName pAsyncProto = (PFN_WSAAsyncGetProtoByName)(void *)GetProcAddress(ws2, "WSAAsyncGetProtoByName");
    PFN_WSACancelAsyncRequest pAsyncCancel = (PFN_WSACancelAsyncRequest)(void *)GetProcAddress(ws2, "WSACancelAsyncRequest");
    CHECK(pStartup && pCleanup && pGai && pFree && pGaiW && pFreeW && pGaiExW && pFreeExW && pGaiCancel &&
          pAsyncHost && pAsyncServ && pAsyncProto && pAsyncCancel, "ws2_32 exports");
    if (!pStartup || !pGai || !pFree || !pGaiW || !pFreeW || !pGaiExW || !pFreeExW || !pGaiCancel) return;

    /* Pre-WSAStartup fast path + NULL frees */
    struct addrinfo *ai = NULL;
    ADDRINFOW *aiw = NULL;
    int r;
    XMM_BEGIN();
    r = pGai("127.0.0.1", "80", NULL, &ai);
    XMM_END("getaddrinfo(not_started)");
    CHECK(r == WSANOTINITIALISED, "pre-startup getaddrinfo=%d", r);

    XMM_BEGIN();
    r = pGaiW(L"127.0.0.1", L"80", NULL, &aiw);
    XMM_END("GetAddrInfoW(not_started)");
    CHECK(r == WSANOTINITIALISED, "pre-startup GetAddrInfoW=%d", r);

    XMM_BEGIN();
    pFree(NULL);
    pFreeW(NULL);
    pFreeExW(NULL);
    XMM_END("freeaddrinfo*(NULL)");

    WSADATA wd;
    CHECK(pStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* Sync getaddrinfo / GetAddrInfoW / GetAddrInfoExW + XMM preservation */
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    XMM_BEGIN();
    r = pGai("127.0.0.1", "80", &hints, &ai);
    XMM_END("getaddrinfo(127.0.0.1)");
    CHECK(r == 0 && ai != NULL, "getaddrinfo r=%d", r);
    XMM_BEGIN();
    pFree(ai);
    XMM_END("freeaddrinfo");

    ADDRINFOW whints;
    memset(&whints, 0, sizeof whints);
    whints.ai_family = AF_INET;
    whints.ai_socktype = SOCK_STREAM;
    XMM_BEGIN();
    r = pGaiW(L"127.0.0.1", L"80", &whints, &aiw);
    XMM_END("GetAddrInfoW(127.0.0.1)");
    CHECK(r == 0 && aiw != NULL, "GetAddrInfoW r=%d", r);
    XMM_BEGIN();
    pFreeW(aiw);
    XMM_END("FreeAddrInfoW");

    PADDRINFOEXW aiex = NULL;
    r = pGaiExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &aiex, NULL, NULL, NULL, NULL);
    CHECK(r == 0 && aiex != NULL, "sync GetAddrInfoExW r=%d", r);
    XMM_BEGIN();
    pFreeExW(aiex);
    XMM_END("FreeAddrInfoExW");

    /* async_pending swap-and-pop stress: 16 concurrent WSAAsyncGet* + middle/front/back cancels */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = async_wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H55AsyncDnsWnd";
    RegisterClassA(&wc);
    HWND hw = CreateWindowA("H55AsyncDnsWnd", "", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA for async DNS");

    static char bufs[16][MAXGETHOSTSTRUCT];
    memset(g_async_handles, 0, sizeof g_async_handles);
    memset(g_async_cancelled, 0, sizeof g_async_cancelled);
    memset(g_async_seen, 0, sizeof g_async_seen);
    g_async_done_cnt = 0;
    g_async_ok_cnt = 0;

    int launched = 0;
    for (int i = 0; i < 16; i++) {
        HANDLE h = NULL;
        if ((i % 3) == 0) h = pAsyncHost(hw, WM_TEST_ASYNC, "127.0.0.1", bufs[i], MAXGETHOSTSTRUCT);
        else if ((i % 3) == 1) h = pAsyncServ(hw, WM_TEST_ASYNC, "http", "tcp", bufs[i], MAXGETHOSTSTRUCT);
        else h = pAsyncProto(hw, WM_TEST_ASYNC, "tcp", bufs[i], MAXGETHOSTSTRUCT);
        g_async_handles[i] = h;
        CHECK(h != NULL, "WSAAsyncGet* #%d", i);
        if (h) launched++;
    }
    /* Cancel front (0), middle (5, 8), back (15) if still in flight */
    int cancel_idxs[4] = { 0, 5, 8, 15 };
    int actually_cancelled = 0;
    for (int c = 0; c < 4; c++) {
        int idx = cancel_idxs[c];
        if (g_async_handles[idx] && pAsyncCancel(g_async_handles[idx]) == 0) {
            g_async_cancelled[idx] = 1;
            actually_cancelled++;
        }
    }
    CHECK(pAsyncCancel((HANDLE)(uintptr_t)0xBADF00D) == SOCKET_ERROR, "cancel invalid async handle");

    int expect = launched - actually_cancelled;
    DWORD t0 = GetTickCount();
    while (g_async_done_cnt < expect && GetTickCount() - t0 < 5000) {
        MSG m;
        while (PeekMessageA(&m, hw, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        if (g_async_done_cnt < expect) Sleep(5);
    }
    CHECK(g_async_done_cnt == expect, "async DNS completed=%ld expect=%d (cancelled=%d)",
          (long)g_async_done_cnt, expect, actually_cancelled);
    CHECK(g_async_ok_cnt == expect, "async DNS ok=%ld expect=%d", (long)g_async_ok_cnt, expect);
    for (int i = 0; i < 16; i++) {
        if (g_async_cancelled[i]) CHECK(g_async_seen[i] == 0, "cancelled async #%d still delivered", i);
        else if (g_async_handles[i]) CHECK(g_async_seen[i] == 1, "async #%d seen=%d", i, g_async_seen[i]);
    }
    DestroyWindow(hw);

    /* gai_pending swap-and-pop stress: 8 concurrent async GetAddrInfoExW + cancels */
    OVERLAPPED ovs[8];
    HANDLE evs[8];
    HANDLE cancels[8];
    PADDRINFOEXW res[8];
    int rc[8];
    memset(ovs, 0, sizeof ovs);
    memset(cancels, 0, sizeof cancels);
    memset(res, 0, sizeof res);
    for (int i = 0; i < 8; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ovs[i].hEvent = evs[i];
        rc[i] = pGaiExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &res[i], NULL, &ovs[i], NULL, &cancels[i]);
        CHECK(rc[i] == WSA_IO_PENDING || rc[i] == 0, "async GetAddrInfoExW #%d rc=%d", i, rc[i]);
    }
    for (int i = 1; i < 8; i += 2) {
        if (rc[i] == WSA_IO_PENDING && cancels[i]) (void)pGaiCancel(&cancels[i]);
    }
    for (int i = 0; i < 8; i++) {
        if (rc[i] == WSA_IO_PENDING) {
            DWORD w = WaitForSingleObject(evs[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "async GetAddrInfoExW #%d wait=%lu", i, (unsigned long)w);
            int st2 = (int)ovs[i].Internal;
            CHECK(st2 == 0 || st2 == WSA_E_CANCELLED || st2 == WSAECANCELLED,
                  "async GetAddrInfoExW #%d final=%d", i, st2);
        }
        if (res[i]) pFreeExW(res[i]);
        CloseHandle(evs[i]);
    }

    pCleanup();
}

/* ---- 3. H55-PRF-10: sync.cpp fls_runs swap-and-pop + monotonic seq per-thread LIFO ---- */
static DWORD g_fls_other, g_fls_outer, g_fls_inner;
static HANDLE g_ev_b_in, g_ev_b_go, g_ev_b_done;
static HANDLE g_ev_a_in_outer, g_ev_a_release_outer;
static volatile LONG g_outer_val_ok = 0;
static volatile LONG g_inner_ran = 0;
static volatile LONG g_outer_exited = 0;
static volatile LONG g_free_blocked_correctly = 0;

static void WINAPI fls_cb_other(void *val)
{
    (void)val;
    SetEvent(g_ev_b_in);
    WaitForSingleObject(g_ev_b_go, 5000);
}

static void WINAPI fls_cb_inner(void *val)
{
    (void)val;
    InterlockedIncrement(&g_inner_ran);
    /* Release Thread B while Thread A has BOTH (outer, seq=2) and (inner, seq=3) in fls_runs,
     * with Thread B at index 0 (seq=1). Thread B's fls_run_end swap-and-pops index 0 with back() (inner)! */
    SetEvent(g_ev_b_go);
    WaitForSingleObject(g_ev_b_done, 5000);
}

typedef struct { void *parent; DWORD slot; void *val; } fiber_set_ctx_t;
static void WINAPI fiber_set_and_return(void *p)
{
    fiber_set_ctx_t *c = (fiber_set_ctx_t *)p;
    FlsSetValue(c->slot, c->val);
    SwitchToFiber(c->parent);
}

static void WINAPI fls_cb_outer_real(void *val)
{
    void *cur = GetCurrentFiber();
    fiber_set_ctx_t ctx = { cur, g_fls_inner, (void *)(uintptr_t)0x2222 };
    void *f_inner = CreateFiber(0, fiber_set_and_return, &ctx);
    CHECK(f_inner != NULL, "CreateFiber inner with ctx");
    if (f_inner) {
        SwitchToFiber(f_inner);
        /* DeleteFiber runs fls_cb_inner on THIS thread while fls_cb_outer_real is active! */
        DeleteFiber(f_inner);
    }
    /* At this exact point:
     *   - Thread B ended while fls_cb_inner was running -> swap-and-popped (inner, A) into index 0!
     *   - fls_cb_inner returned -> fls_run_end(A, false) MUST have popped (inner, A, highest seq), NOT (outer, A)!
     *   - Therefore, our own g_fls_outer slot on the current fiber MUST STILL be 'val' (NOT cleared to NULL),
     *     AND a concurrent FlsFree(g_fls_outer) from Thread C MUST still block until we return! */
    if (FlsGetValue(g_fls_outer) == val)
        InterlockedExchange(&g_outer_val_ok, 1);

    SetEvent(g_ev_a_in_outer);
    WaitForSingleObject(g_ev_a_release_outer, 5000);
    InterlockedExchange(&g_outer_exited, 1);
}

static DWORD WINAPI fls_thread_b(LPVOID unused)
{
    (void)unused;
    void *main_f = ConvertThreadToFiber(NULL);
    fiber_set_ctx_t ctx = { main_f, g_fls_other, (void *)(uintptr_t)0x1111 };
    void *fb = CreateFiber(0, fiber_set_and_return, &ctx);
    SwitchToFiber(fb);
    DeleteFiber(fb);
    SetEvent(g_ev_b_done);
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI fls_thread_c_free(LPVOID unused)
{
    (void)unused;
    WaitForSingleObject(g_ev_a_in_outer, 5000);
    /* Start releasing Thread A after a brief pause so FlsFree definitely enters fls_wait_runs first */
    FlsFree(g_fls_outer);
    if (InterlockedCompareExchange(&g_outer_exited, 0, 0) == 1)
        InterlockedExchange(&g_free_blocked_correctly, 1);
    return 0;
}

static DWORD WINAPI fls_releaser_thread(LPVOID unused)
{
    (void)unused;
    WaitForSingleObject(g_ev_a_in_outer, 5000);
    Sleep(40);
    SetEvent(g_ev_a_release_outer);
    return 0;
}

/* Also test fls_run_end(..., all=true) via ExitThread inside nested FLS callback */
static DWORD g_fls_exit_outer, g_fls_exit_inner;
static HANDLE g_ev_exit_in;
static void WINAPI fls_cb_exit_inner(void *v)
{
    (void)v;
    SetEvent(g_ev_exit_in);
    ExitThread(0);   /* triggers tt_fls_thread_gone -> fls_run_end(tid, true) with 2 active entries! */
}
static void WINAPI fls_cb_exit_outer(void *v)
{
    (void)v;
    void *cur = GetCurrentFiber();
    fiber_set_ctx_t ctx = { cur, g_fls_exit_inner, (void *)(uintptr_t)0x4444 };
    void *fi = CreateFiber(0, fiber_set_and_return, &ctx);
    SwitchToFiber(fi);
    DeleteFiber(fi);
}
static DWORD WINAPI fls_exit_thread(LPVOID unused)
{
    (void)unused;
    void *mf = ConvertThreadToFiber(NULL);
    fiber_set_ctx_t ctx = { mf, g_fls_exit_outer, (void *)(uintptr_t)0x3333 };
    void *fo = CreateFiber(0, fiber_set_and_return, &ctx);
    SwitchToFiber(fo);
    DeleteFiber(fo);
    ConvertFiberToThread();
    return 0;
}

static void test_fls_runs(void)
{
    g_fls_other = FlsAlloc(fls_cb_other);
    g_fls_outer = FlsAlloc(fls_cb_outer_real);
    g_fls_inner = FlsAlloc(fls_cb_inner);
    CHECK(g_fls_other != FLS_OUT_OF_INDEXES && g_fls_outer != FLS_OUT_OF_INDEXES && g_fls_inner != FLS_OUT_OF_INDEXES,
          "FlsAlloc 3 slots");
    if (g_fls_other == FLS_OUT_OF_INDEXES || g_fls_outer == FLS_OUT_OF_INDEXES || g_fls_inner == FLS_OUT_OF_INDEXES) return;

    g_ev_b_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_b_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_b_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_a_in_outer = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_a_release_outer = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE tb = CreateThread(NULL, 0, fls_thread_b, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_ev_b_in, 5000) == WAIT_OBJECT_0, "Thread B entered fls_cb_other");

    HANDLE tc = CreateThread(NULL, 0, fls_thread_c_free, NULL, 0, NULL);
    HANDLE tr = CreateThread(NULL, 0, fls_releaser_thread, NULL, 0, NULL);

    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL, "ConvertThreadToFiber main");
    /* Put g_fls_outer on main fiber's own FLS block via a worker fiber f_outer so FlsGetValue(g_fls_outer) checks f_outer?
     * Note: DeleteFiber(f_outer) calls fls_run_callbacks(f_outer_data), while FlsGetValue reads CURRENT fiber's block!
     * Wait: on Windows & Titania, FlsGetValue inside a fiber-deletion callback reads the CURRENT thread/fiber's FLS block,
     * NOT the deleted fiber's block — so test FlsFree(g_fls_outer) blocking (which checks fls_runs directly!) AND
     * also set g_fls_outer on the current fiber to verify the current fiber's slot isn't clobbered! */
    FlsSetValue(g_fls_outer, (void *)(uintptr_t)0xABCD);
    fiber_set_ctx_t ctx = { main_f, g_fls_outer, (void *)(uintptr_t)0xABCD };
    void *fo = CreateFiber(0, fiber_set_and_return, &ctx);
    SwitchToFiber(fo);
    DeleteFiber(fo);
    FlsSetValue(g_fls_outer, NULL);
    ConvertFiberToThread();

    CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0, "join tb");
    CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "join tc (FlsFree)");
    CHECK(WaitForSingleObject(tr, 5000) == WAIT_OBJECT_0, "join tr");
    CHECK(g_inner_ran == 1, "fls_cb_inner ran=%ld", (long)g_inner_ran);
    CHECK(g_outer_val_ok == 1, "outer slot intact while still inside fls_cb_outer_real");
    CHECK(g_free_blocked_correctly == 1, "FlsFree(g_fls_outer) waited until fls_cb_outer_real finished");

    FlsFree(g_fls_other);
    FlsFree(g_fls_inner);
    CloseHandle(tb); CloseHandle(tc); CloseHandle(tr);
    CloseHandle(g_ev_b_in); CloseHandle(g_ev_b_go); CloseHandle(g_ev_b_done);
    CloseHandle(g_ev_a_in_outer); CloseHandle(g_ev_a_release_outer);

    /* Part B: ExitThread inside nested FLS callback -> fls_run_end(tid, all=true) single-pass swap-and-pop */
    g_fls_exit_outer = FlsAlloc(fls_cb_exit_outer);
    g_fls_exit_inner = FlsAlloc(fls_cb_exit_inner);
    g_ev_exit_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE te = CreateThread(NULL, 0, fls_exit_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_ev_exit_in, 5000) == WAIT_OBJECT_0, "exit thread entered inner cb");
    CHECK(WaitForSingleObject(te, 5000) == WAIT_OBJECT_0, "join exit thread");
    /* If fls_run_end(..., true) leaked either entry, FlsFree would hang forever! */
    CHECK(FlsFree(g_fls_exit_outer) != 0, "FlsFree(exit_outer) after ExitThread");
    CHECK(FlsFree(g_fls_exit_inner) != 0, "FlsFree(exit_inner) after ExitThread");
    CloseHandle(te);
    CloseHandle(g_ev_exit_in);
}

/* ---- 4. H55-PRF-10: xinput.cpp xi.pads swap-and-pop + deterministic id tie-break ---- */
typedef struct { XINPUT_CAPABILITIES Capabilities; WORD VendorId, ProductId, VersionNumber, unk1; DWORD unk2; } caps_ex_t;
typedef DWORD (WINAPI *PFN_XInputGetCapabilitiesEx)(DWORD, DWORD, DWORD, caps_ex_t *);
typedef DWORD (WINAPI *PFN_XInputGetState)(DWORD, XINPUT_STATE *);

static int wait_slot_pid(PFN_XInputGetCapabilitiesEx pCapsEx, DWORD slot, WORD want_pid)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000) {
        caps_ex_t c;
        memset(&c, 0, sizeof c);
        if (pCapsEx(1, slot, 0, &c) == ERROR_SUCCESS && c.ProductId == want_pid) return 1;
        Sleep(5);
    }
    return 0;
}

static int wait_slot_empty(PFN_XInputGetCapabilitiesEx pCapsEx, DWORD slot)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000) {
        caps_ex_t c;
        memset(&c, 0, sizeof c);
        if (pCapsEx(1, slot, 0, &c) == ERROR_DEVICE_NOT_CONNECTED) return 1;
        Sleep(5);
    }
    return 0;
}

static void send_pad_cmd(const char *cmd_win_path, const char *text)
{
    HANDLE f = CreateFileA(cmd_win_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, text, (DWORD)strlen(text), &w, NULL);
        CloseHandle(f);
    }
}

static void test_xinput(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "load xinput1_4.dll");
    if (!xi) return;
    PFN_XInputGetState pGetState = (PFN_XInputGetState)(void *)GetProcAddress(xi, "XInputGetState");
    PFN_XInputGetCapabilitiesEx pCapsEx = (PFN_XInputGetCapabilitiesEx)(void *)GetProcAddress(xi, (LPCSTR)108);
    CHECK(pGetState != NULL && pCapsEx != NULL, "xinput1_4 exports");
    if (!pGetState || !pCapsEx) return;

    XINPUT_STATE st;
    CHECK(pGetState(4, &st) == ERROR_BAD_ARGUMENTS, "XInputGetState(4) invalid");

    const char *cmd_path = getenv("TITANIA_H55_PAD_CMD");
    if (!cmd_path || !*cmd_path) return;

    /* 7 synthetic pads (PIDs 1..7) connected in order: slots 0..3 hold PIDs 1, 2, 3, 4; waiting: 5, 6, 7. */
    CHECK(wait_slot_pid(pCapsEx, 0, 1), "initial slot 0 = PID 1");
    CHECK(wait_slot_pid(pCapsEx, 1, 2), "initial slot 1 = PID 2");
    CHECK(wait_slot_pid(pCapsEx, 2, 3), "initial slot 2 = PID 3");
    CHECK(wait_slot_pid(pCapsEx, 3, 4), "initial slot 3 = PID 4");

    /* Unplug pad 0 (PID 1): promotes PID 5 to slot 0, swap-and-pops PID 7 into xi.pads[0]! */
    send_pad_cmd(cmd_path, "unplug 0\n");
    CHECK(wait_slot_pid(pCapsEx, 0, 5), "after unplug 0: slot 0 promoted to PID 5");

    /* Hide PID 2 (last_slot=1), PID 6, and PID 7 (now at xi.pads[0], before PID 2!): only slot 1 is free. */
    CHECK(SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x045e/0x0002,0x045e/0x0006,0x045e/0x0007"),
          "set SDL_GAMECONTROLLER_IGNORE_DEVICES (hide 2,6,7)");
    CHECK(wait_slot_empty(pCapsEx, 1), "after hiding PID 2/6/7: slot 1 empty");

    /* Simultaneously unhide PID 2 and PID 7 (keeping PID 6 hidden):
     * apply_filter_locked MUST sort newly unhidden pads by id so PID 2 restores last_slot=1
     * instead of PID 7 (at xi.pads[0]) stealing slot 1! */
    CHECK(SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x045e/0x0006"),
          "unhide PID 2 and PID 7 simultaneously");
    CHECK(wait_slot_pid(pCapsEx, 1, 2), "simultaneous unhide restored PID 2 to slot 1 (not PID 7)");

    /* Unhide PID 6 as well before testing unplug arrival-order tie-break. */
    CHECK(SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL), "clear SDL_GAMECONTROLLER_IGNORE_DEVICES");
    CHECK(wait_slot_pid(pCapsEx, 1, 2), "slot 1 still PID 2 after clearing ignore list");

    /* Unplug pad 1 (PID 2): waiting pads are PID 7 (at xi.pads[0]!) and PID 6 (at xi.pads[5]).
     * Arrival-order tie-breaker (q->id < best->id) MUST promote PID 6 (NOT PID 7)! */
    send_pad_cmd(cmd_path, "unplug 1\n");
    CHECK(wait_slot_pid(pCapsEx, 1, 6), "after unplug 1: slot 1 promoted to PID 6 (arrival-order tie-break)");

    /* Unplug pad 2 (PID 3): remaining waiting pad PID 7 promoted to slot 2 */
    send_pad_cmd(cmd_path, "unplug 2\n");
    CHECK(wait_slot_pid(pCapsEx, 2, 7), "after unplug 2: slot 2 promoted to PID 7");

    send_pad_cmd(cmd_path, "quit\n");
}

int main(void)
{
    test_d3dkmt();
    test_ws2_dns();
    test_fls_runs();
    test_xinput();
    if (g_fail) {
        printf("TEST_H55_P1_D3D_DNS_SYNC_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P1_D3D_DNS_SYNC_1440 OK\n");
    return 0;
}
