/* Regression test for Bug Hunt 35:
 *  - H35-DLK-03 (ws2_32_dns.cpp): GetAddrInfoExCancel must not deadlock if gai_thread is terminated via TerminateThread
 *  - H35-PERF-07 (vblank.cpp): tt_vblank_wait per-thread timerslack caching works across repeated DwmFlush calls
 *  - H35-PERF-09 (ole32_ole.cpp, rpcrt4.cpp): 0-spill IsEqualGUID, UuidCreate/Nil/IsNil/Equal/Compare/Hash, RpcStringFreeA/W
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef INT (WINAPI *pGetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **, void *, LPOVERLAPPED, void *, LPHANDLE);
typedef INT (WINAPI *pGetAddrInfoExCancel)(LPHANDLE);
typedef INT (WINAPI *pGetAddrInfoExOverlappedResult)(LPOVERLAPPED);
typedef void (WINAPI *pFreeAddrInfoExW)(void *);
typedef HRESULT (WINAPI *pDwmFlush)(void);
typedef BOOL (WINAPI *pIsEqualGUID)(const GUID *, const GUID *);
typedef LONG (WINAPI *pUuidCreate)(GUID *);
typedef LONG (WINAPI *pUuidCreateNil)(GUID *);
typedef int (WINAPI *pUuidIsNil)(const GUID *, LONG *);
typedef int (WINAPI *pUuidEqual)(const GUID *, const GUID *, LONG *);
typedef int (WINAPI *pUuidCompare)(const GUID *, const GUID *, LONG *);
typedef WORD (WINAPI *pUuidHash)(const GUID *, LONG *);
typedef LONG (WINAPI *pUuidToStringA)(const GUID *, unsigned char **);
typedef LONG (WINAPI *pUuidToStringW)(const GUID *, unsigned short **);
typedef LONG (WINAPI *pRpcStringFreeA)(unsigned char **);
typedef LONG (WINAPI *pRpcStringFreeW)(unsigned short **);

static pGetAddrInfoExCancel g_cancel_fn;

struct cancel_arg {
    HANDLE cancel_handle;
    int rc;
    volatile LONG entered;
};

static DWORD WINAPI cancel_thread_fn(void *p)
{
    struct cancel_arg *a = (struct cancel_arg *)p;
    InterlockedExchange(&a->entered, 1);
    a->rc = g_cancel_fn(&a->cancel_handle);
    return 0;
}

static int snapshot_tids(DWORD *out, int cap)
{
    int n = 0;
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && n < cap)
                out[n++] = te.th32ThreadID;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return n;
}

static int tid_in_list(DWORD tid, const DWORD *list, int n)
{
    for (int i = 0; i < n; i++)
        if (list[i] == tid) return 1;
    return 0;
}

static void test_h35_dlk_03_dns(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    CHECK(ws2 != NULL, "ws2_32 handle");
    pGetAddrInfoExW pGaiExW = (pGetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW");
    g_cancel_fn = (pGetAddrInfoExCancel)GetProcAddress(ws2, "GetAddrInfoExCancel");
    pGetAddrInfoExOverlappedResult pGaiOvRes = (pGetAddrInfoExOverlappedResult)GetProcAddress(ws2, "GetAddrInfoExOverlappedResult");
    pFreeAddrInfoExW pFreeExW = (pFreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW");
    CHECK(pGaiExW && g_cancel_fn && pGaiOvRes && pFreeExW, "ws2_32 DNS exports");
    if (!pGaiExW || !g_cancel_fn || !pGaiOvRes || !pFreeExW) return;

    /* 1. Normal async cancel on slow.titania.invalid */
    {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *res = NULL;
        HANDLE cancel = NULL;
        int rc = pGaiExW(L"slow.titania.invalid", L"80", 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
        CHECK(rc == WSA_IO_PENDING, "normal slow GetAddrInfoExW rc=%d", rc);
        CHECK(cancel != NULL, "normal slow cancel handle");
        if (rc == WSA_IO_PENDING && cancel) {
            int crc = g_cancel_fn(&cancel);
            CHECK(crc == 0, "normal GetAddrInfoExCancel rc=%d", crc);
            DWORD w = WaitForSingleObject(ov.hEvent, 3000);
            CHECK(w == WAIT_OBJECT_0, "normal cancel event wait=%lu", (unsigned long)w);
            int ovr = pGaiOvRes(&ov);
            CHECK(ovr == 10111 /* WSA_E_CANCELLED */, "normal cancel ovr=%d", ovr);
        }
        CloseHandle(ov.hEvent);
    }

    /* 2. H35-DLK-03: Suspend gai_thread, park GetAddrInfoExCancel on &found->c, TerminateThread(gai_thread) -> cancel MUST wake! */
    {
        DWORD before[128];
        int n_before = snapshot_tids(before, 128);

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *res = NULL;
        HANDLE cancel = NULL;
        int rc = pGaiExW(L"slow.titania.invalid", L"80", 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
        CHECK(rc == WSA_IO_PENDING && cancel != NULL, "term-worker GetAddrInfoExW rc=%d", rc);

        DWORD worker_tid = 0;
        for (int tries = 0; tries < 50 && !worker_tid; tries++) {
            DWORD after[128];
            int n_after = snapshot_tids(after, 128);
            for (int i = 0; i < n_after; i++) {
                if (!tid_in_list(after[i], before, n_before)) {
                    worker_tid = after[i];
                    break;
                }
            }
            if (!worker_tid) Sleep(5);
        }
        CHECK(worker_tid != 0, "found gai_thread tid");

        if (worker_tid) {
            HANDLE wh = OpenThread(THREAD_SUSPEND_RESUME | THREAD_TERMINATE | SYNCHRONIZE, FALSE, worker_tid);
            CHECK(wh != NULL, "OpenThread(gai_thread)");
            if (wh) {
                /* Wait briefly so gai_thread has entered its condvar wait (and armed q_undo), then suspend it */
                Sleep(30);
                DWORD sc = SuspendThread(wh);
                CHECK(sc != (DWORD)-1, "SuspendThread(gai_thread) sc=%lu", (unsigned long)sc);

                struct cancel_arg arg;
                arg.cancel_handle = cancel;
                arg.rc = -1;
                arg.entered = 0;
                HANDLE ct = CreateThread(NULL, 0, cancel_thread_fn, &arg, 0, NULL);
                CHECK(ct != NULL, "CreateThread(cancel_thread_fn)");
                if (ct) {
                    /* Give cancel_thread_fn time to park inside tt_cond_wait_look(&found->c, &found->m) */
                    while (!InterlockedCompareExchange(&arg.entered, 0, 0)) Sleep(1);
                    Sleep(50);

                    /* Terminate the suspended gai_thread: q_undo (at_end=true) MUST set ov_done and broadcast &q->c */
                    BOOL tok = TerminateThread(wh, 1);
                    CHECK(tok != FALSE, "TerminateThread(gai_thread)");

                    DWORD w = WaitForSingleObject(ct, 3000);
                    CHECK(w == WAIT_OBJECT_0, "GetAddrInfoExCancel woke after gai_thread TerminateThread (wait=%lu)", (unsigned long)w);
                    if (w == WAIT_OBJECT_0) {
                        CHECK(arg.rc == 0, "GetAddrInfoExCancel rc=%d", arg.rc);
                    }
                    CloseHandle(ct);
                }
                CloseHandle(wh);
            }
        }
        CloseHandle(ov.hEvent);
    }

    /* 3. Subsequent numeric async lookup drains retired gai_req cleanly and succeeds */
    {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *res = NULL;
        HANDLE cancel = NULL;
        int rc = pGaiExW(L"127.0.0.1", L"80", 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
        CHECK(rc == WSA_IO_PENDING, "post-terminate numeric GetAddrInfoExW rc=%d", rc);
        if (rc == WSA_IO_PENDING) {
            DWORD w = WaitForSingleObject(ov.hEvent, 3000);
            CHECK(w == WAIT_OBJECT_0, "post-terminate numeric wait=%lu", (unsigned long)w);
            CHECK(pGaiOvRes(&ov) == 0 && res != NULL, "post-terminate numeric ovr=%d res=%p", pGaiOvRes(&ov), res);
            if (res) pFreeExW(res);
        }
        CloseHandle(ov.hEvent);
    }

    WSACleanup();
}

static void test_h35_perf_07_vblank(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibrary(dwmapi.dll)");
    if (!dwm) return;
    pDwmFlush pFlush = (pDwmFlush)GetProcAddress(dwm, "DwmFlush");
    CHECK(pFlush != NULL, "GetProcAddress(DwmFlush)");
    if (!pFlush) { FreeLibrary(dwm); return; }

    DWORD t0 = GetTickCount();
    for (int i = 0; i < 4; i++) {
        HRESULT hr = pFlush();
        CHECK(hr == S_OK, "DwmFlush[%d] hr=0x%08lx", i, (unsigned long)hr);
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 3000, "4x DwmFlush elapsed=%lu ms", (unsigned long)dt);
    FreeLibrary(dwm);
}

#ifdef __x86_64__
static int call_preserve_xmm(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t *ret_out)
{
    uint64_t want[20], got[20], saved[20];
    for (int i = 0; i < 10; i++) {
        want[2 * i]     = 0xA55A0123456789ABULL + (uint64_t)i * 0x1111111111111111ULL;
        want[2 * i + 1] = ~want[2 * i];
    }
    uintptr_t args[4] = { (uintptr_t)fn, a1, a2, a3 };
    uintptr_t rv = 0;
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%[sv])\n"
        "movdqu %%xmm7,  0x10(%[sv])\n"
        "movdqu %%xmm8,  0x20(%[sv])\n"
        "movdqu %%xmm9,  0x30(%[sv])\n"
        "movdqu %%xmm10, 0x40(%[sv])\n"
        "movdqu %%xmm11, 0x50(%[sv])\n"
        "movdqu %%xmm12, 0x60(%[sv])\n"
        "movdqu %%xmm13, 0x70(%[sv])\n"
        "movdqu %%xmm14, 0x80(%[sv])\n"
        "movdqu %%xmm15, 0x90(%[sv])\n"
        "movdqu 0x00(%[w]), %%xmm6\n"
        "movdqu 0x10(%[w]), %%xmm7\n"
        "movdqu 0x20(%[w]), %%xmm8\n"
        "movdqu 0x30(%[w]), %%xmm9\n"
        "movdqu 0x40(%[w]), %%xmm10\n"
        "movdqu 0x50(%[w]), %%xmm11\n"
        "movdqu 0x60(%[w]), %%xmm12\n"
        "movdqu 0x70(%[w]), %%xmm13\n"
        "movdqu 0x80(%[w]), %%xmm14\n"
        "movdqu 0x90(%[w]), %%xmm15\n"
        "mov 0x08(%[a]), %%rcx\n"
        "mov 0x10(%[a]), %%rdx\n"
        "mov 0x18(%[a]), %%r8\n"
        "mov 0x00(%[a]), %%rax\n"
        "sub $32, %%rsp\n"
        "call *%%rax\n"
        "add $32, %%rsp\n"
        "mov %%rax, %[rv]\n"
        "movdqu %%xmm6,  0x00(%[g])\n"
        "movdqu %%xmm7,  0x10(%[g])\n"
        "movdqu %%xmm8,  0x20(%[g])\n"
        "movdqu %%xmm9,  0x30(%[g])\n"
        "movdqu %%xmm10, 0x40(%[g])\n"
        "movdqu %%xmm11, 0x50(%[g])\n"
        "movdqu %%xmm12, 0x60(%[g])\n"
        "movdqu %%xmm13, 0x70(%[g])\n"
        "movdqu %%xmm14, 0x80(%[g])\n"
        "movdqu %%xmm15, 0x90(%[g])\n"
        "movdqu 0x00(%[sv]), %%xmm6\n"
        "movdqu 0x10(%[sv]), %%xmm7\n"
        "movdqu 0x20(%[sv]), %%xmm8\n"
        "movdqu 0x30(%[sv]), %%xmm9\n"
        "movdqu 0x40(%[sv]), %%xmm10\n"
        "movdqu 0x50(%[sv]), %%xmm11\n"
        "movdqu 0x60(%[sv]), %%xmm12\n"
        "movdqu 0x70(%[sv]), %%xmm13\n"
        "movdqu 0x80(%[sv]), %%xmm14\n"
        "movdqu 0x90(%[sv]), %%xmm15\n"
        : [rv] "=&r"(rv)
        : [a] "r"(args), [w] "r"(want), [g] "r"(got), [sv] "r"(saved)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    if (ret_out) *ret_out = rv;
    return memcmp(want, got, sizeof(want)) == 0;
}
#define CHECK_XMM_MASK(fn, a1, a2, a3, mask, expect_ret, name) do { \
    uintptr_t _rv = 0; \
    int _ok = call_preserve_xmm((void *)(fn), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), &_rv); \
    CHECK(_ok, "XMM6-15 preserved across %s", name); \
    CHECK((_rv & (uintptr_t)(mask)) == ((uintptr_t)(expect_ret) & (uintptr_t)(mask)), "%s ret=0x%lx expected=0x%lx", name, (unsigned long)(_rv & (uintptr_t)(mask)), (unsigned long)((uintptr_t)(expect_ret) & (uintptr_t)(mask))); \
} while (0)
#define CHECK_XMM(fn, a1, a2, a3, expect_ret, name) CHECK_XMM_MASK(fn, a1, a2, a3, 0xFFFFFFFFu, expect_ret, name)
#else
#define CHECK_XMM_MASK(fn, a1, a2, a3, mask, expect_ret, name) do { (void)(fn); (void)(a1); (void)(a2); (void)(a3); (void)(mask); (void)(expect_ret); (void)(name); } while (0)
#define CHECK_XMM(fn, a1, a2, a3, expect_ret, name) do { (void)(fn); (void)(a1); (void)(a2); (void)(a3); (void)(expect_ret); (void)(name); } while (0)
#endif

static void test_h35_perf_09_guid_rpc(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(ole != NULL && rpc != NULL, "LoadLibrary ole32/rpcrt4");
    if (!ole || !rpc) return;

    pIsEqualGUID fnIsEqualGUID = (pIsEqualGUID)GetProcAddress(ole, "IsEqualGUID");
    pUuidCreate fnUuidCreate = (pUuidCreate)GetProcAddress(rpc, "UuidCreate");
    pUuidCreateNil fnUuidCreateNil = (pUuidCreateNil)GetProcAddress(rpc, "UuidCreateNil");
    pUuidIsNil fnUuidIsNil = (pUuidIsNil)GetProcAddress(rpc, "UuidIsNil");
    pUuidEqual fnUuidEqual = (pUuidEqual)GetProcAddress(rpc, "UuidEqual");
    pUuidCompare fnUuidCompare = (pUuidCompare)GetProcAddress(rpc, "UuidCompare");
    pUuidHash fnUuidHash = (pUuidHash)GetProcAddress(rpc, "UuidHash");
    pUuidToStringA fnUuidToStrA = (pUuidToStringA)GetProcAddress(rpc, "UuidToStringA");
    pUuidToStringW fnUuidToStrW = (pUuidToStringW)GetProcAddress(rpc, "UuidToStringW");
    pRpcStringFreeA fnFreeA = (pRpcStringFreeA)GetProcAddress(rpc, "RpcStringFreeA");
    pRpcStringFreeW fnFreeW = (pRpcStringFreeW)GetProcAddress(rpc, "RpcStringFreeW");
    CHECK(fnIsEqualGUID && fnUuidCreate && fnUuidCreateNil && fnUuidIsNil && fnUuidEqual &&
          fnUuidCompare && fnUuidHash && fnUuidToStrA && fnUuidToStrW && fnFreeA && fnFreeW,
          "all ole32/rpcrt4 exports resolved");
    if (!fnIsEqualGUID || !fnUuidCreate || !fnUuidCreateNil || !fnUuidIsNil || !fnUuidEqual ||
        !fnUuidCompare || !fnUuidHash || !fnUuidToStrA || !fnUuidToStrW || !fnFreeA || !fnFreeW)
        return;

    /* Allocate 3 contiguous pages: [RW][RO][NOACCESS] for fault & straddle tests */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (!pages) return;
    memset(pages, 0x5A, 4096);
    memset(pages + 4096, 0x00, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "PAGE_READONLY");
    CHECK(VirtualProtect(pages + 8192, 4096, PAGE_NOACCESS, &oldp), "PAGE_NOACCESS");
    const GUID *bad_g = (const GUID *)(pages + 8192);
    LONG *ro_st = (LONG *)(pages + 4096);

    GUID g1 = { 0x11223344u, 0x5566u, 0x7788u, { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 } };
    GUID g1_copy = g1;
    GUID g2_lo = g1; g2_lo.Data1 ^= 1;
    GUID g2_hi = g1; g2_hi.Data4[7] ^= 1;
    GUID nil = { 0, 0, 0, { 0 } };

    /* IsEqualGUID */
    CHECK_XMM(fnIsEqualGUID, &g1, &g1_copy, 0, TRUE, "IsEqualGUID");
    CHECK(fnIsEqualGUID(&g1, &g1_copy) == TRUE, "IsEqualGUID equal");
    CHECK(fnIsEqualGUID(&g1, &g2_lo) == FALSE, "IsEqualGUID diff lo");
    CHECK(fnIsEqualGUID(&g1, &g2_hi) == FALSE, "IsEqualGUID diff hi");
    CHECK(fnIsEqualGUID(NULL, &g1) == FALSE && fnIsEqualGUID(&g1, NULL) == FALSE, "IsEqualGUID NULL");
    CHECK(fnIsEqualGUID(bad_g, &g1) == FALSE && fnIsEqualGUID(&g1, bad_g) == FALSE, "IsEqualGUID bad ptr");

    /* UuidCreate + page-straddle no-partial-write */
    GUID u1 = nil, u2 = nil;
    CHECK_XMM(fnUuidCreate, &u1, 0, 0, 0, "UuidCreate");
    CHECK(fnUuidCreate(&u1) == 0 && fnUuidCreate(&u2) == 0, "UuidCreate OK");
    CHECK((u1.Data3 & 0xF000u) == 0x4000u && (u1.Data4[0] & 0xC0u) == 0x80u, "UuidCreate v4/variant");
    CHECK(memcmp(&u1, &u2, sizeof(GUID)) != 0, "UuidCreate distinct");
    CHECK(fnUuidCreate(NULL) == 87, "UuidCreate NULL");
    CHECK(fnUuidCreate((GUID *)(pages + 4096)) == 87, "UuidCreate RO");
    GUID *straddle = (GUID *)(pages + 4096 - 8);
    CHECK(fnUuidCreate(straddle) == 87, "UuidCreate straddle RW|RO");
    for (int i = 0; i < 8; i++) CHECK(pages[4096 - 8 + i] == 0x5A, "UuidCreate straddle no partial write [%d]", i);

    /* UuidCreateNil */
    GUID tmp = u1;
    CHECK_XMM(fnUuidCreateNil, &tmp, 0, 0, 0, "UuidCreateNil");
    CHECK(fnUuidCreateNil(&tmp) == 0, "UuidCreateNil");
    CHECK(memcmp(&tmp, &nil, sizeof(GUID)) == 0, "UuidCreateNil zeroed");
    CHECK(fnUuidCreateNil(NULL) == 0 && fnUuidCreateNil((GUID *)(pages + 4096)) == 0, "UuidCreateNil NULL/RO");

    /* UuidIsNil */
    LONG st = -1;
    CHECK_XMM(fnUuidIsNil, &nil, &st, 0, 1, "UuidIsNil");
    CHECK(fnUuidIsNil(&nil, &st) == 1 && st == 0, "UuidIsNil nil");
    CHECK(fnUuidIsNil(NULL, &st) == 1 && st == 0, "UuidIsNil NULL");
    CHECK(fnUuidIsNil(&g1, &st) == 0 && st == 0, "UuidIsNil non-nil");
    CHECK(fnUuidIsNil(&g1, NULL) == 0 && fnUuidIsNil(&nil, NULL) == 1, "UuidIsNil st=NULL");
    st = -1;
    CHECK(fnUuidIsNil(bad_g, &st) == 0 && st == 87, "UuidIsNil bad ptr");
    CHECK(fnUuidIsNil(&nil, ro_st) == 0, "UuidIsNil RO st");

    /* UuidEqual */
    st = -1;
    CHECK_XMM(fnUuidEqual, &g1, &g1_copy, &st, 1, "UuidEqual");
    CHECK(fnUuidEqual(&g1, &g1_copy, &st) == 1 && st == 0, "UuidEqual eq");
    CHECK(fnUuidEqual(&g1, &g2_lo, &st) == 0 && st == 0, "UuidEqual diff lo");
    CHECK(fnUuidEqual(&g1, &g2_hi, &st) == 0 && st == 0, "UuidEqual diff hi");
    CHECK(fnUuidEqual(NULL, &nil, &st) == 1 && fnUuidEqual(NULL, NULL, &st) == 1, "UuidEqual NULL==nil");
    st = -1;
    CHECK(fnUuidEqual(bad_g, &g1, &st) == 0 && st == 87, "UuidEqual bad a");
    st = -1;
    CHECK(fnUuidEqual(&g1, bad_g, &st) == 0 && st == 87, "UuidEqual bad b");
    CHECK(fnUuidEqual(&g1, &g1_copy, ro_st) == 0, "UuidEqual RO st");

    /* UuidCompare (unsigned Data1/Data2/Data3, big-endian byte order Data4[0..7]) */
    GUID c_lo = { 0x7FFFFFFFu, 0x0001u, 0x0001u, { 0x7F, 0, 0, 0, 0, 0, 0, 0x7F } };
    GUID c_hi = { 0x80000000u, 0x0001u, 0x0001u, { 0x7F, 0, 0, 0, 0, 0, 0, 0x7F } };
    GUID c_d2 = { 0x7FFFFFFFu, 0x8000u, 0x0001u, { 0x7F, 0, 0, 0, 0, 0, 0, 0x7F } };
    GUID c_d3 = { 0x7FFFFFFFu, 0x0001u, 0x8000u, { 0x7F, 0, 0, 0, 0, 0, 0, 0x7F } };
    GUID c_d40 = { 0x7FFFFFFFu, 0x0001u, 0x0001u, { 0x80, 0, 0, 0, 0, 0, 0, 0x00 } };
    GUID c_d47 = { 0x7FFFFFFFu, 0x0001u, 0x0001u, { 0x7F, 0, 0, 0, 0, 0, 0, 0x80 } };
    CHECK_XMM(fnUuidCompare, &c_lo, &c_lo, &st, 0, "UuidCompare");
    CHECK(fnUuidCompare(&c_lo, &c_lo, &st) == 0 && st == 0, "UuidCompare eq");
    CHECK(fnUuidCompare(&c_lo, &c_hi, &st) == -1 && fnUuidCompare(&c_hi, &c_lo, &st) == 1, "UuidCompare Data1 unsigned");
    CHECK(fnUuidCompare(&c_lo, &c_d2, &st) == -1 && fnUuidCompare(&c_d2, &c_lo, &st) == 1, "UuidCompare Data2 unsigned");
    CHECK(fnUuidCompare(&c_lo, &c_d3, &st) == -1 && fnUuidCompare(&c_d3, &c_lo, &st) == 1, "UuidCompare Data3 unsigned");
    CHECK(fnUuidCompare(&c_lo, &c_d40, &st) == -1 && fnUuidCompare(&c_d40, &c_lo, &st) == 1, "UuidCompare Data4[0] unsigned");
    CHECK(fnUuidCompare(&c_lo, &c_d47, &st) == -1 && fnUuidCompare(&c_d47, &c_lo, &st) == 1, "UuidCompare Data4[7] unsigned");
    CHECK(fnUuidCompare(NULL, &nil, &st) == 0 && fnUuidCompare(NULL, &c_lo, &st) == -1, "UuidCompare NULL");
    st = -1;
    CHECK(fnUuidCompare(bad_g, &c_lo, &st) == 0 && st == 87, "UuidCompare bad");
    CHECK(fnUuidCompare(&c_lo, &c_hi, ro_st) == 0, "UuidCompare RO st");

    /* UuidHash */
    WORD w[8];
    memcpy(w, &g1, sizeof(w));
    WORD expect_h = (WORD)(w[0] ^ w[1] ^ w[2] ^ w[3] ^ w[4] ^ w[5] ^ w[6] ^ w[7]);
    CHECK_XMM_MASK(fnUuidHash, &g1, &st, 0, 0xFFFFu, expect_h, "UuidHash");
    CHECK(fnUuidHash(&g1, &st) == expect_h && st == 0, "UuidHash exact");
    CHECK(fnUuidHash(NULL, &st) == 0 && st == 0, "UuidHash NULL");
    CHECK(fnUuidHash(&nil, &st) == 0 && st == 0, "UuidHash nil");
    st = -1;
    CHECK(fnUuidHash(bad_g, &st) == 0 && st == 87, "UuidHash bad");
    CHECK(fnUuidHash(&g1, ro_st) == 0, "UuidHash RO st");

    /* RpcStringFreeA / RpcStringFreeW */
    unsigned char *sa = NULL;
    unsigned short *sw = NULL;
    CHECK(fnUuidToStrA(&g1, &sa) == 0 && sa != NULL, "UuidToStringA");
    CHECK(fnUuidToStrW(&g1, &sw) == 0 && sw != NULL, "UuidToStringW");
#ifdef __x86_64__
    CHECK_XMM(fnFreeA, &sa, 0, 0, 0, "RpcStringFreeA");
#else
    CHECK(fnFreeA(&sa) == 0, "RpcStringFreeA valid");
#endif
    CHECK(sa == NULL, "RpcStringFreeA nulled");
    CHECK(fnFreeA(&sa) == 0 && sa == NULL, "RpcStringFreeA NULL-slot");
    CHECK(fnFreeA(NULL) == 87, "RpcStringFreeA NULL");
    CHECK(fnFreeA((unsigned char **)(pages + 4096)) == 87, "RpcStringFreeA RO");
    CHECK(fnFreeA((unsigned char **)(pages + 8192)) == 87, "RpcStringFreeA NOACCESS");

#ifdef __x86_64__
    CHECK_XMM(fnFreeW, &sw, 0, 0, 0, "RpcStringFreeW");
#else
    CHECK(fnFreeW(&sw) == 0, "RpcStringFreeW valid");
#endif
    CHECK(sw == NULL, "RpcStringFreeW nulled");
    CHECK(fnFreeW(&sw) == 0 && sw == NULL, "RpcStringFreeW NULL-slot");
    CHECK(fnFreeW(NULL) == 87, "RpcStringFreeW NULL");
    CHECK(fnFreeW((unsigned short **)(pages + 4096)) == 87, "RpcStringFreeW RO");
    CHECK(fnFreeW((unsigned short **)(pages + 8192)) == 87, "RpcStringFreeW NOACCESS");

    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(rpc);
    FreeLibrary(ole);
}

int main(void)
{
    test_h35_dlk_03_dns();
    test_h35_perf_07_vblank();
    test_h35_perf_09_guid_rpc();
    if (fails) {
        fprintf(stderr, "TEST_H35_P1_DLK_DNS_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H35_P1_DLK_DNS_1440 OK\n");
    return 0;
}
