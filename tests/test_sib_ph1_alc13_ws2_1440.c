/* Regression test for SIB-PH1-ALC-13 (K32QueryWorkingSetEx 16-page mincore ENOMEM fallback)
 * and GetAddressByNameA >64-entry lpiProtocols scan (hunt63-av-parity P3 #2). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef BOOL (WINAPI *pfn_K32QueryWorkingSetEx)(HANDLE, PVOID, DWORD);

static pfn_K32QueryWorkingSetEx pK32QueryWorkingSetEx;

static int should_touch_page(size_t idx)
{
    return (idx == 0) || (idx == 15) || (idx == 16) || (idx == 17) ||
           (idx == 511) || (idx == 512) || (idx == 1023) || (idx == 1024) ||
           (idx == 1039) || ((idx % 7) == 0);
}

static void test_query_working_set_ex_batches(void)
{
    /* 1040 pages = 1 full vec[1024] batch + 16-page tail batch */
    enum { NPAGES = 1040 };
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, (SIZE_T)NPAGES * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 1040 pages");
    if (!mem) return;

    for (size_t i = 0; i < NPAGES; i++) {
        if (should_touch_page(i))
            mem[i * 4096u] = (BYTE)(i & 0xFFu);
    }

    PSAPI_WORKING_SET_EX_INFORMATION *info = (PSAPI_WORKING_SET_EX_INFORMATION *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, NPAGES * sizeof(*info));
    CHECK(info != NULL, "HeapAlloc info");
    if (info) {
        for (size_t i = 0; i < NPAGES; i++) {
            /* Include non-zero page offsets on odd pages to check page alignment */
            info[i].VirtualAddress = mem + i * 4096u + ((i & 1u) ? 123u : 0u);
        }
        SetLastError(0x13579Bu);
        BOOL ok = pK32QueryWorkingSetEx(GetCurrentProcess(), info, (DWORD)(NPAGES * sizeof(*info)));
        CHECK(ok, "K32QueryWorkingSetEx 1040 pages ok=%d err=%lu", ok, (unsigned long)GetLastError());
        CHECK(GetLastError() == 0x13579Bu, "K32QueryWorkingSetEx preserved LastError=%lu", (unsigned long)GetLastError());
        for (size_t i = 0; i < NPAGES; i++) {
            int want = should_touch_page(i);
            int got = info[i].VirtualAttributes.Valid ? 1 : 0;
            if (got != want) {
                CHECK(0, "page %u Valid=%d want=%d", (unsigned)i, got, want);
                break;
            }
            if (want) {
                DWORD prot = (DWORD)info[i].VirtualAttributes.Win32Protection;
                if (prot != PAGE_READWRITE) {
                    CHECK(0, "page %u Win32Protection=0x%lx want=0x%x", (unsigned)i, (unsigned long)prot, PAGE_READWRITE);
                    break;
                }
            }
        }

        /* Boundary slice lengths: k=1, k=16, k=17, k=33 */
        static const DWORD lens[] = { 1, 16, 17, 33 };
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            DWORD cnt = lens[li];
            for (DWORD j = 0; j < cnt; j++) {
                info[j].VirtualAddress = mem + j * 4096u;
                info[j].VirtualAttributes.Flags = (ULONG_PTR)-1;
            }
            CHECK(pK32QueryWorkingSetEx(GetCurrentProcess(), info, cnt * (DWORD)sizeof(*info)),
                  "K32QueryWorkingSetEx k=%lu", (unsigned long)cnt);
            for (DWORD j = 0; j < cnt; j++) {
                int want = should_touch_page(j);
                if ((info[j].VirtualAttributes.Valid ? 1 : 0) != want) {
                    CHECK(0, "k=%lu page %lu Valid=%u want=%d",
                          (unsigned long)cnt, (unsigned long)j, (unsigned)info[j].VirtualAttributes.Valid, want);
                    break;
                }
            }
        }

        /* Mixed protection & state: RO (touched), NOACCESS, GUARD, MEM_RESERVE */
        BYTE *mix = (BYTE *)VirtualAlloc(NULL, 4u * 4096u, MEM_RESERVE, PAGE_READWRITE);
        CHECK(mix != NULL, "VirtualAlloc mix reserve");
        if (mix) {
            CHECK(VirtualAlloc(mix, 3u * 4096u, MEM_COMMIT, PAGE_READWRITE) != NULL, "commit 3 pages");
            mix[0] = 0xAA;
            mix[4096] = 0xBB;
            mix[8192] = 0xCC;
            DWORD oldp = 0;
            CHECK(VirtualProtect(mix, 4096u, PAGE_READONLY, &oldp), "VP RO");
            CHECK(VirtualProtect(mix + 4096u, 4096u, PAGE_NOACCESS, &oldp), "VP NOACCESS");
            CHECK(VirtualProtect(mix + 8192u, 4096u, PAGE_READWRITE | PAGE_GUARD, &oldp), "VP GUARD");

            PSAPI_WORKING_SET_EX_INFORMATION mi[4];
            memset(mi, 0, sizeof(mi));
            for (int j = 0; j < 4; j++) mi[j].VirtualAddress = mix + j * 4096u;
            CHECK(pK32QueryWorkingSetEx(GetCurrentProcess(), mi, sizeof(mi)), "K32QueryWorkingSetEx mix");
            CHECK(mi[0].VirtualAttributes.Valid == 1 && mi[0].VirtualAttributes.Win32Protection == PAGE_READONLY,
                  "RO page Valid=%u prot=0x%lx", (unsigned)mi[0].VirtualAttributes.Valid,
                  (unsigned long)mi[0].VirtualAttributes.Win32Protection);
            CHECK(mi[1].VirtualAttributes.Valid == 0, "NOACCESS Valid=%u", (unsigned)mi[1].VirtualAttributes.Valid);
            CHECK(mi[2].VirtualAttributes.Valid == 0, "GUARD Valid=%u", (unsigned)mi[2].VirtualAttributes.Valid);
            CHECK(mi[3].VirtualAttributes.Flags == 0, "MEM_RESERVE Flags=0x%llx",
                  (unsigned long long)mi[3].VirtualAttributes.Flags);
            VirtualFree(mix, 0, MEM_RELEASE);
        }

        /* Error validation */
        CHECK(!pK32QueryWorkingSetEx(GetCurrentProcess(), info, sizeof(*info) - 1u), "short size fails");
        CHECK(!pK32QueryWorkingSetEx(GetCurrentProcess(), NULL, sizeof(*info)), "NULL buf fails");
        CHECK(!pK32QueryWorkingSetEx((HANDLE)(ULONG_PTR)0xDEAD, info, sizeof(*info)), "bad handle fails");

        HeapFree(GetProcessHeap(), 0, info);
    }

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* Concurrent VirtualFree(MEM_RELEASE) while K32QueryWorkingSetEx queries a 256-page slice
 * followed by a 32-page stable region in the same call: exercises mincore ENOMEM 16-page
 * chunked fallback + single-page fallback and verifies zero stale vec[] pollution. */
enum { CHURN_PAGES = 256, STABLE_PAGES = 32, CHURN_ITERS = 250 };

struct churn_ctx {
    volatile LONG state; /* 0=worker alloc, 1=ready to query, 2=querying (worker frees), 3=done */
    void *volatile base;
    volatile LONG stop;
};

static DWORD WINAPI churn_worker(LPVOID arg)
{
    struct churn_ctx *c = (struct churn_ctx *)arg;
    for (int iter = 0; iter < CHURN_ITERS && !InterlockedCompareExchange(&c->stop, 0, 0); iter++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, (SIZE_T)CHURN_PAGES * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) break;
        p[0] = 1;
        p[15 * 4096u] = 2;
        p[16 * 4096u] = 3;
        p[17 * 4096u] = 4;
        p[127 * 4096u] = 5;
        p[255 * 4096u] = 6;
        InterlockedExchangePointer(&c->base, p);
        InterlockedExchange(&c->state, 1);

        while (InterlockedCompareExchange(&c->state, 1, 1) == 1 && !InterlockedCompareExchange(&c->stop, 0, 0))
            YieldProcessor();

        /* Unmap while main thread is mid-K32QueryWorkingSetEx */
        VirtualFree(p, 0, MEM_RELEASE);

        while (InterlockedCompareExchange(&c->state, 0, 3) != 3 && !InterlockedCompareExchange(&c->stop, 0, 0))
            YieldProcessor();
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}

static void test_query_working_set_ex_concurrent_unmap(void)
{
    BYTE *stable = (BYTE *)VirtualAlloc(NULL, (SIZE_T)STABLE_PAGES * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(stable != NULL, "VirtualAlloc stable");
    if (!stable) return;
    for (int i = 0; i < STABLE_PAGES; i += 2)
        stable[i * 4096u] = (BYTE)(0x40 + i);

    PSAPI_WORKING_SET_EX_INFORMATION *info = (PSAPI_WORKING_SET_EX_INFORMATION *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, (CHURN_PAGES + STABLE_PAGES) * sizeof(*info));
    CHECK(info != NULL, "HeapAlloc concurrent info");
    if (!info) {
        VirtualFree(stable, 0, MEM_RELEASE);
        return;
    }

    struct churn_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    HANDLE th = CreateThread(NULL, 0, churn_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread churn_worker");
    if (th) {
        for (int iter = 0; iter < CHURN_ITERS; iter++) {
            while (InterlockedCompareExchange(&ctx.state, 1, 1) != 1) {
                if (InterlockedCompareExchange(&ctx.stop, 0, 0)) break;
                YieldProcessor();
            }
            if (InterlockedCompareExchange(&ctx.stop, 0, 0)) break;

            BYTE *p = (BYTE *)InterlockedCompareExchangePointer(&ctx.base, NULL, NULL);
            for (int i = 0; i < CHURN_PAGES; i++) {
                info[i].VirtualAddress = p + i * 4096u;
                info[i].VirtualAttributes.Flags = 0;
            }
            for (int i = 0; i < STABLE_PAGES; i++) {
                info[CHURN_PAGES + i].VirtualAddress = stable + i * 4096u;
                info[CHURN_PAGES + i].VirtualAttributes.Flags = 0;
            }

            /* Release worker to VirtualFree concurrently with K32QueryWorkingSetEx */
            InterlockedExchange(&ctx.state, 2);
            SetLastError(0x2468Au);
            BOOL ok = pK32QueryWorkingSetEx(GetCurrentProcess(), info,
                                            (DWORD)((CHURN_PAGES + STABLE_PAGES) * sizeof(*info)));
            CHECK(ok, "concurrent K32QueryWorkingSetEx iter=%d err=%lu", iter, (unsigned long)GetLastError());
            CHECK(GetLastError() == 0x2468Au, "concurrent preserved LastError iter=%d", iter);

            /* Stable tail entries must always match exact resident pattern */
            for (int i = 0; i < STABLE_PAGES; i++) {
                int want = ((i & 1) == 0);
                int got = info[CHURN_PAGES + i].VirtualAttributes.Valid ? 1 : 0;
                if (got != want) {
                    CHECK(0, "iter=%d stable[%d] Valid=%d want=%d", iter, i, got, want);
                    break;
                }
                if (want && info[CHURN_PAGES + i].VirtualAttributes.Win32Protection != PAGE_READWRITE) {
                    CHECK(0, "iter=%d stable[%d] prot=0x%lx", iter, i,
                          (unsigned long)info[CHURN_PAGES + i].VirtualAttributes.Win32Protection);
                    break;
                }
            }
            InterlockedExchange(&ctx.state, 3);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 10000);
        CloseHandle(th);
    }

    HeapFree(GetProcessHeap(), 0, info);
    VirtualFree(stable, 0, MEM_RELEASE);
}

static void test_get_address_by_name_protocols(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE hMsw = LoadLibraryA("mswsock.dll");
    typedef int (WINAPI *gabn_a_t)(DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *);
    gabn_a_t pGabnA = hMsw ? (gabn_a_t)(void *)GetProcAddress(hMsw, "GetAddressByNameA") : NULL;
    CHECK(pGabnA != NULL, "resolve mswsock!GetAddressByNameA");
    if (pGabnA) {
        GUID gTcp80 = { 0x00090050, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        int protos[100];
        for (int i = 0; i < 98; i++) protos[i] = 250;
        protos[98] = IPPROTO_TCP;
        protos[99] = 0;
        BYTE out_buf[1024];
        DWORD out_len = sizeof(out_buf);
        int cnt = pGabnA(0, &gTcp80, "localhost", protos, 4 /* RES_SERVICE */, NULL, out_buf, &out_len, NULL, NULL);
        CHECK(cnt >= 1, "GetAddressByNameA >64 lpiProtocols index 98 (cnt=%d err=%d)", cnt, WSAGetLastError());

        void *na = VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (na) {
            out_len = sizeof(out_buf);
            CHECK(pGabnA(0, &gTcp80, "localhost", (int *)na, 4, NULL, out_buf, &out_len, NULL, NULL) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEFAULT, "GetAddressByNameA NOACCESS protos -> WSAEFAULT");
            VirtualFree(na, 0, MEM_RELEASE);
        }
    }
    if (hMsw) FreeLibrary(hMsw);
    WSACleanup();
}

int main(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pK32QueryWorkingSetEx = hk32 ? (pfn_K32QueryWorkingSetEx)(void *)GetProcAddress(hk32, "K32QueryWorkingSetEx") : NULL;
    CHECK(pK32QueryWorkingSetEx != NULL, "resolve K32QueryWorkingSetEx");
    if (pK32QueryWorkingSetEx) {
        test_query_working_set_ex_batches();
        test_query_working_set_ex_concurrent_unmap();
    }
    test_get_address_by_name_protocols();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_ALC13_WS2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC13_WS2_1440 OK\n");
    return 0;
}
