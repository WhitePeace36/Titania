/*
 * Regression tests for Bug Hunt 79 Domain 1 (w1440-h79-p0-dlk):
 *   - H79-AV-01 (P0): dnsapi DnsServiceBrowse & DnsStartMulticastQuery use-after-std::move
 *   - H79-LIM-01:     dnsapi DnsServiceCopyInstance >1024-char instance/host names
 *   - H79-AV-02:      iphlpapi ConvertRemoteInterfaceAliasToLuid on non-LAA i386
 *   - H79-DLK-01:     file_path tt_ads_dir_has_streams single-flight under SuspendThread/TerminateThread
 *   - H79-DLK-02:     iphlpapi interfaces_shared single-flight under SuspendThread/TerminateThread
 *   - H79-DLK-03:     ws2_32_dns resolve_cached single-flight under SuspendThread/TerminateThread
 *   - H79-DLK-04:     pipe IOCP relay & overlapped write concurrency under SuspendThread
 *   - H79-DLK-05:     ntdll_syscalls_ext SetThreadExecutionState & winmm_midi synth_acquire under SuspendThread
 *   - H79-DLK-06:     ntdll_vm AweWaitGuard::wait under SuspendThread
 *   - H79-DLK-07/12:  loader, winmm_mci, rtworkq UnwindUndo hoisting & retire drain
 *   - H79-DLK-08:     comsvcs async_worker SEH/termination split unwind
 *   - H79-DLK-09:     dirwatch tt_dirwatch_root_removed / deliver_locked
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* =========================================================================
 * 1. H79-AV-01 (P0) & H79-LIM-01: dnsapi DnsServiceBrowse, DnsStartMulticastQuery,
 *    and DnsServiceCopyInstance (>1024-char names)
 * ========================================================================= */
typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} H79_DNS_SERVICE_INSTANCE;

typedef struct { void *reserved; } H79_DNS_SERVICE_CANCEL;

typedef struct {
    ULONG Version;
    LONG QueryStatus;
    ULONG64 QueryOptions;
    void *pQueryRecords;
    void *Reserved;
} H79_DNS_QUERY_RESULT;

typedef void (WINAPI *H79_BROWSE_CB)(DWORD status, void *ctx, void *recs);
typedef void (WINAPI *H79_REG_CB)(DWORD status, void *ctx, H79_DNS_SERVICE_INSTANCE *inst);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    H79_BROWSE_CB pBrowseCallback;
    void *pQueryContext;
} H79_DNS_SERVICE_BROWSE_REQUEST;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    H79_DNS_SERVICE_INSTANCE *pServiceInstance;
    H79_REG_CB pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} H79_DNS_SERVICE_REGISTER_REQUEST;

typedef struct {
    WCHAR nameBuf[256];
    WORD wType;
    void *pSubscription;
    void *pWnfCallbackParams;
    ULONG stateNameData[2];
} H79_MDNS_QUERY_HANDLE;

typedef void (WINAPI *H79_MDNS_CB)(void *ctx, H79_MDNS_QUERY_HANDLE *h, H79_DNS_QUERY_RESULT *res);

typedef struct {
    ULONG Version;
    ULONG ulRefCount;
    const WCHAR *Query;
    WORD QueryType;
    ULONG64 QueryOptions;
    ULONG InterfaceIndex;
    H79_MDNS_CB pQueryCallback;
    void *pQueryContext;
    BOOL fAnswerReceived;
    ULONG ulResendCount;
} H79_MDNS_QUERY_REQUEST;

typedef H79_DNS_SERVICE_INSTANCE *(WINAPI *PFN_ConstructInst)(
    const WCHAR *, const WCHAR *, const DWORD *, const void *, WORD, WORD, WORD, DWORD, const WCHAR **, const WCHAR **);
typedef H79_DNS_SERVICE_INSTANCE *(WINAPI *PFN_CopyInst)(H79_DNS_SERVICE_INSTANCE *);
typedef void (WINAPI *PFN_FreeInst)(H79_DNS_SERVICE_INSTANCE *);
typedef DWORD (WINAPI *PFN_Register)(H79_DNS_SERVICE_REGISTER_REQUEST *, H79_DNS_SERVICE_CANCEL *);
typedef DWORD (WINAPI *PFN_DeRegister)(H79_DNS_SERVICE_REGISTER_REQUEST *, H79_DNS_SERVICE_CANCEL *);
typedef LONG (WINAPI *PFN_Browse)(H79_DNS_SERVICE_BROWSE_REQUEST *, H79_DNS_SERVICE_CANCEL *);
typedef LONG (WINAPI *PFN_BrowseCancel)(H79_DNS_SERVICE_CANCEL *);
typedef LONG (WINAPI *PFN_StartMdns)(H79_MDNS_QUERY_REQUEST *, H79_MDNS_QUERY_HANDLE *);
typedef LONG (WINAPI *PFN_StopMdns)(H79_MDNS_QUERY_HANDLE *);
typedef void (WINAPI *PFN_RecordListFree)(void *, int);

static PFN_RecordListFree g_pDnsRecordListFree = NULL;
static PFN_FreeInst g_pDnsServiceFreeInstance = NULL;
static PFN_BrowseCancel g_pDnsServiceBrowseCancel = NULL;

typedef struct {
    HANDLE ev;
    volatile LONG hits;
    H79_DNS_SERVICE_CANCEL *self_cancel;
} H79_BROWSE_CTX;

static void WINAPI h79_reg_cb(DWORD status, void *ctx, H79_DNS_SERVICE_INSTANCE *inst)
{
    (void)status;
    if (inst && g_pDnsServiceFreeInstance) g_pDnsServiceFreeInstance(inst);
    SetEvent((HANDLE)ctx);
}

static void WINAPI h79_browse_cb(DWORD status, void *ctx, void *recs)
{
    H79_BROWSE_CTX *bc = (H79_BROWSE_CTX *)ctx;
    if (status == 0 && recs) {
        InterlockedIncrement(&bc->hits);
        if (bc->self_cancel && g_pDnsServiceBrowseCancel) {
            g_pDnsServiceBrowseCancel(bc->self_cancel);
        }
        SetEvent(bc->ev);
    }
    if (recs && g_pDnsRecordListFree) g_pDnsRecordListFree(recs, 1);
}

static void WINAPI h79_mdns_cb(void *ctx, H79_MDNS_QUERY_HANDLE *h, H79_DNS_QUERY_RESULT *res)
{
    H79_BROWSE_CTX *bc = (H79_BROWSE_CTX *)ctx;
    (void)h;
    if (res && res->QueryStatus == 0 && res->pQueryRecords) {
        InterlockedIncrement(&bc->hits);
        SetEvent(bc->ev);
        if (g_pDnsRecordListFree) g_pDnsRecordListFree(res->pQueryRecords, 1);
    }
}

static void test_h79_dnsapi(void)
{
    HMODULE hDns = LoadLibraryA("dnsapi.dll");
    CHECK(hDns != NULL, "LoadLibrary dnsapi.dll");
    if (!hDns) return;

    PFN_ConstructInst pConstruct = (PFN_ConstructInst)GetProcAddress(hDns, "DnsServiceConstructInstance");
    PFN_CopyInst pCopy = (PFN_CopyInst)GetProcAddress(hDns, "DnsServiceCopyInstance");
    g_pDnsServiceFreeInstance = (PFN_FreeInst)GetProcAddress(hDns, "DnsServiceFreeInstance");
    PFN_Register pReg = (PFN_Register)GetProcAddress(hDns, "DnsServiceRegister");
    PFN_DeRegister pDeReg = (PFN_DeRegister)GetProcAddress(hDns, "DnsServiceDeRegister");
    PFN_Browse pBrowse = (PFN_Browse)GetProcAddress(hDns, "DnsServiceBrowse");
    g_pDnsServiceBrowseCancel = (PFN_BrowseCancel)GetProcAddress(hDns, "DnsServiceBrowseCancel");
    PFN_StartMdns pStartMdns = (PFN_StartMdns)GetProcAddress(hDns, "DnsStartMulticastQuery");
    PFN_StopMdns pStopMdns = (PFN_StopMdns)GetProcAddress(hDns, "DnsStopMulticastQuery");
    g_pDnsRecordListFree = (PFN_RecordListFree)GetProcAddress(hDns, "DnsRecordListFree");

    CHECK(pConstruct && pCopy && g_pDnsServiceFreeInstance && pReg && pDeReg &&
          pBrowse && g_pDnsServiceBrowseCancel && pStartMdns && pStopMdns && g_pDnsRecordListFree,
          "dnsapi exports missing");
    if (!pConstruct || !pCopy || !g_pDnsServiceFreeInstance || !pReg || !pDeReg ||
        !pBrowse || !g_pDnsServiceBrowseCancel || !pStartMdns || !pStopMdns || !g_pDnsRecordListFree)
        return;

    /* H79-LIM-01: DnsServiceCopyInstance must handle >1024-char instance/host names */
    {
        WCHAR long_inst[1600], long_host[1600];
        for (int i = 0; i < 1500; i++) {
            long_inst[i] = (WCHAR)(L'a' + (i % 26));
            long_host[i] = (WCHAR)(L'A' + (i % 26));
        }
        wcscpy(long_inst + 1500, L"._h79lim._tcp.local");
        wcscpy(long_host + 1500, L".local");
        DWORD ip4 = 0x0100007Fu;
        H79_DNS_SERVICE_INSTANCE *orig = pConstruct(long_inst, long_host, &ip4, NULL, 8080, 0, 0, 0, NULL, NULL);
        CHECK(orig != NULL, "DnsServiceConstructInstance >1024 failed");
        if (orig) {
            H79_DNS_SERVICE_INSTANCE *cp = pCopy(orig);
            CHECK(cp != NULL, "H79-LIM-01 DnsServiceCopyInstance >1024 failed");
            if (cp) {
                CHECK(cp->pszInstanceName && wcscmp(cp->pszInstanceName, long_inst) == 0,
                      "H79-LIM-01 copied pszInstanceName mismatch");
                CHECK(cp->pszHostName && wcscmp(cp->pszHostName, long_host) == 0,
                      "H79-LIM-01 copied pszHostName mismatch");
                g_pDnsServiceFreeInstance(cp);
            }
            g_pDnsServiceFreeInstance(orig);
        }
    }

    /* H79-AV-01 (P0): DnsServiceBrowse & DnsStartMulticastQuery must immediately match registered local service */
    {
        DWORD ip4 = 0x0100007Fu;
        H79_DNS_SERVICE_INSTANCE *inst = pConstruct(
            L"H79Svc._h79test._tcp.local", L"h79host.local", &ip4, NULL, 4242, 0, 0, 0, NULL, NULL);
        CHECK(inst != NULL, "DnsServiceConstructInstance for browse");
        if (inst) {
            HANDLE reg_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            H79_DNS_SERVICE_REGISTER_REQUEST rreq = { 0 };
            H79_DNS_SERVICE_CANCEL rcan = { 0 };
            rreq.Version = 1;
            rreq.pServiceInstance = inst;
            rreq.pRegisterCompletionCallback = h79_reg_cb;
            rreq.pQueryContext = reg_ev;
            DWORD rr = pReg(&rreq, &rcan);
            CHECK(rr == 9506u /* DNS_REQUEST_PENDING */, "DnsServiceRegister rr=%lu", (unsigned long)rr);
            CHECK(WaitForSingleObject(reg_ev, 3000) == WAIT_OBJECT_0, "DnsServiceRegister cb wait");

            /* Browse with self-cancel inside callback (exact nsi_dns 5d path) */
            H79_BROWSE_CTX bctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, NULL };
            H79_DNS_SERVICE_CANCEL bcan = { 0 };
            bctx.self_cancel = &bcan;
            H79_DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
            breq.Version = 1;
            breq.QueryName = L"_h79test._tcp.local";
            breq.pBrowseCallback = h79_browse_cb;
            breq.pQueryContext = &bctx;
            LONG br = pBrowse(&breq, &bcan);
            CHECK(br == 9506L, "H79-AV-01 DnsServiceBrowse br=%ld", (long)br);
            CHECK(WaitForSingleObject(bctx.ev, 3000) == WAIT_OBJECT_0 && bctx.hits >= 1,
                  "H79-AV-01 DnsServiceBrowse immediate match failed (hits=%ld)", (long)bctx.hits);
            CloseHandle(bctx.ev);

            /* DnsStartMulticastQuery for host A record */
            H79_BROWSE_CTX mctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, NULL };
            H79_MDNS_QUERY_HANDLE mh = { 0 };
            H79_MDNS_QUERY_REQUEST mreq = { 0 };
            mreq.Version = 1;
            mreq.Query = L"h79host.local";
            mreq.QueryType = 1 /* DNS_TYPE_A */;
            mreq.pQueryCallback = h79_mdns_cb;
            mreq.pQueryContext = &mctx;
            LONG mr = pStartMdns(&mreq, &mh);
            CHECK(mr == 0, "H79-AV-01 DnsStartMulticastQuery mr=%ld", (long)mr);
            CHECK(WaitForSingleObject(mctx.ev, 3000) == WAIT_OBJECT_0 && mctx.hits >= 1,
                  "H79-AV-01 DnsStartMulticastQuery immediate match failed (hits=%ld)", (long)mctx.hits);
            pStopMdns(&mh);
            CloseHandle(mctx.ev);

            ResetEvent(reg_ev);
            pDeReg(&rreq, NULL);
            WaitForSingleObject(reg_ev, 3000);
            CloseHandle(reg_ev);
            g_pDnsServiceFreeInstance(inst);
        }
    }
}

/* =========================================================================
 * 2. H79-AV-02 & H79-DLK-02: iphlpapi ConvertRemoteInterfaceAliasToLuid &
 *    interfaces_shared under SuspendThread/TerminateThread
 * ========================================================================= */
typedef DWORD (WINAPI *PFN_AliasToLuid)(const WCHAR *, ULONG64 *);
typedef DWORD (WINAPI *PFN_RemoteAliasToLuid)(const WCHAR *, const WCHAR *, ULONG64 *);
typedef ULONG (WINAPI *PFN_GetAdaptersAddresses)(ULONG, ULONG, void *, void *, ULONG *);

static volatile LONG g_stop_ifc = 0;
static PFN_GetAdaptersAddresses g_pGetAdaptersAddresses = NULL;

static DWORD WINAPI ifc_stress_worker(LPVOID p)
{
    (void)p;
    BYTE buf[16384];
    while (!InterlockedCompareExchange(&g_stop_ifc, 0, 0)) {
        ULONG sz = sizeof(buf);
        g_pGetAdaptersAddresses(AF_UNSPEC, 0, NULL, buf, &sz);
    }
    return 0;
}

static void test_h79_iphlpapi(void)
{
    HMODULE hIp = LoadLibraryA("iphlpapi.dll");
    CHECK(hIp != NULL, "LoadLibrary iphlpapi.dll");
    if (!hIp) return;

    PFN_AliasToLuid pLocal = (PFN_AliasToLuid)GetProcAddress(hIp, "ConvertInterfaceAliasToLuid");
    PFN_RemoteAliasToLuid pRemote = (PFN_RemoteAliasToLuid)GetProcAddress(hIp, "ConvertRemoteInterfaceAliasToLuid");
    g_pGetAdaptersAddresses = (PFN_GetAdaptersAddresses)GetProcAddress(hIp, "GetAdaptersAddresses");
    CHECK(pLocal && pRemote && g_pGetAdaptersAddresses, "iphlpapi exports missing");
    if (!pLocal || !pRemote || !g_pGetAdaptersAddresses) return;

    /* H79-AV-02: non-LAA i386 host-pointer clamp in ConvertRemoteInterfaceAliasToLuid */
    ULONG64 luid1 = 0, luid2 = 0;
    DWORD r1 = pLocal(L"Loopback Pseudo-Interface 1", &luid1);
    DWORD r2 = pRemote(NULL, L"Loopback Pseudo-Interface 1", &luid2);
    CHECK(r1 == 0 && luid1 != 0, "ConvertInterfaceAliasToLuid r1=%lu luid=%llx", (unsigned long)r1, (unsigned long long)luid1);
    CHECK(r2 == 0 && luid2 == luid1, "H79-AV-02 ConvertRemoteInterfaceAliasToLuid r2=%lu luid2=%llx luid1=%llx",
          (unsigned long)r2, (unsigned long long)luid2, (unsigned long long)luid1);

    /* H79-DLK-02: interfaces_shared single-flight under SuspendThread & TerminateThread */
    InterlockedExchange(&g_stop_ifc, 0);
    HANDLE t1 = CreateThread(NULL, 0, ifc_stress_worker, NULL, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, ifc_stress_worker, NULL, 0, NULL);
    for (int i = 0; i < 12; i++) {
        if (t1) {
            SuspendThread(t1);
            ULONG sz = 0;
            g_pGetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &sz);
            ResumeThread(t1);
        }
        Sleep(1);
    }
    if (t2) {
        TerminateThread(t2, 0);
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "ifc t2 terminate join");
        CloseHandle(t2);
    }
    InterlockedExchange(&g_stop_ifc, 1);
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "ifc t1 join");
        CloseHandle(t1);
    }
    /* Post-termination query must NOT hang on wedged ifc_refreshing */
    ULONG sz = 0;
    ULONG rc = g_pGetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &sz);
    CHECK(rc == ERROR_BUFFER_OVERFLOW || rc == ERROR_SUCCESS, "H79-DLK-02 post-term GetAdaptersAddresses rc=%lu", (unsigned long)rc);
}

/* =========================================================================
 * 3. H79-DLK-01: file_path ADS dir single-flight under SuspendThread/TerminateThread
 * ========================================================================= */
static volatile LONG g_stop_ads = 0;

static DWORD WINAPI ads_scan_worker(LPVOID p)
{
    const WCHAR *base = (const WCHAR *)p;
    WCHAR path[MAX_PATH];
    int n = 0;
    while (!InterlockedCompareExchange(&g_stop_ads, 0, 0)) {
        swprintf(path, MAX_PATH, L"%ls\\d%d\\f.txt", base, n++ % 8);
        GetFileAttributesW(path);
    }
    return 0;
}

static void test_h79_file_ads_sf(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], sub[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%lsh79_ads_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    for (int i = 0; i < 8; i++) {
        swprintf(sub, MAX_PATH, L"%ls\\d%d", base, i);
        CreateDirectoryW(sub, NULL);
    }
    InterlockedExchange(&g_stop_ads, 0);
    HANDLE t1 = CreateThread(NULL, 0, ads_scan_worker, (void *)base, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, ads_scan_worker, (void *)base, 0, NULL);
    for (int i = 0; i < 12; i++) {
        if (t1) {
            SuspendThread(t1);
            swprintf(sub, MAX_PATH, L"%ls\\d%d\\f.txt", base, i % 8);
            GetFileAttributesW(sub);
            ResumeThread(t1);
        }
        Sleep(1);
    }
    if (t2) {
        TerminateThread(t2, 0);
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "ads t2 terminate join");
        CloseHandle(t2);
    }
    InterlockedExchange(&g_stop_ads, 1);
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "ads t1 join");
        CloseHandle(t1);
    }
    /* Post-termination lookup in all dirs must not hang; also exercise ADS sidecar + builtin loader */
    {
        WCHAR ads_file[MAX_PATH], ads_stream[MAX_PATH];
        swprintf(ads_file, MAX_PATH, L"%ls\\d0\\ads.txt", base);
        swprintf(ads_stream, MAX_PATH, L"%ls\\d0\\ads.txt:h79", base);
        HANDLE hf = CreateFileW(ads_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "main", 4, &wr, NULL);
            CloseHandle(hf);
            HANDLE hs = CreateFileW(ads_stream, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (hs != INVALID_HANDLE_VALUE) {
                WriteFile(hs, "side", 4, &wr, NULL);
                CloseHandle(hs);
                HANDLE hr = CreateFileW(ads_stream, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hr != INVALID_HANDLE_VALUE, "H79-DLK-01 ADS stream open");
                if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
                DeleteFileW(ads_stream);
            }
            DeleteFileW(ads_file);
        }
        HMODULE hSh = LoadLibraryW(L"shell32.dll");
        CHECK(hSh != NULL, "H79-AV-05 builtin LoadLibraryW shell32.dll");
        if (hSh) FreeLibrary(hSh);
    }
    for (int i = 0; i < 8; i++) {
        swprintf(sub, MAX_PATH, L"%ls\\d%d\\probe.txt", base, i);
        GetFileAttributesW(sub);
        swprintf(sub, MAX_PATH, L"%ls\\d%d", base, i);
        RemoveDirectoryW(sub);
    }
    RemoveDirectoryW(base);
}

/* =========================================================================
 * 4. H79-DLK-03: ws2_32_dns resolve_cached single-flight under Suspend/Terminate
 * ========================================================================= */
typedef int (WSAAPI *PFN_WSAStartup)(WORD, LPWSADATA);
typedef int (WSAAPI *PFN_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef void (WSAAPI *PFN_freeaddrinfo)(struct addrinfo *);

static PFN_getaddrinfo g_pgetaddrinfo = NULL;
static PFN_freeaddrinfo g_pfreeaddrinfo = NULL;
static volatile LONG g_stop_dns = 0;

static DWORD WINAPI dns_sf_worker(LPVOID p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_stop_dns, 0, 0)) {
        struct addrinfo *ai = NULL;
        if (g_pgetaddrinfo("localhost", "80", NULL, &ai) == 0 && ai)
            g_pfreeaddrinfo(ai);
    }
    return 0;
}

static void test_h79_ws2_dns_sf(void)
{
    HMODULE hWs = LoadLibraryA("ws2_32.dll");
    CHECK(hWs != NULL, "LoadLibrary ws2_32.dll");
    if (!hWs) return;
    PFN_WSAStartup pWsa = (PFN_WSAStartup)GetProcAddress(hWs, "WSAStartup");
    g_pgetaddrinfo = (PFN_getaddrinfo)GetProcAddress(hWs, "getaddrinfo");
    g_pfreeaddrinfo = (PFN_freeaddrinfo)GetProcAddress(hWs, "freeaddrinfo");
    if (!pWsa || !g_pgetaddrinfo || !g_pfreeaddrinfo) return;
    WSADATA wd;
    pWsa(MAKEWORD(2, 2), &wd);
    /* Warm up glibc NSS one-time pthread_once before suspending worker threads;
     * use a distinct name so "localhost" still misses Titania's dns_cache and exercises dns_sf_map. */
    {
        struct addrinfo *warm = NULL;
        if (g_pgetaddrinfo("h79-nss-warmup.invalid", "80", NULL, &warm) == 0 && warm)
            g_pfreeaddrinfo(warm);
    }

    InterlockedExchange(&g_stop_dns, 0);
    HANDLE t1 = CreateThread(NULL, 0, dns_sf_worker, NULL, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, dns_sf_worker, NULL, 0, NULL);
    for (int i = 0; i < 10; i++) {
        if (t1) {
            SuspendThread(t1);
            struct addrinfo *ai = NULL;
            if (g_pgetaddrinfo("localhost", "80", NULL, &ai) == 0 && ai) g_pfreeaddrinfo(ai);
            ResumeThread(t1);
        }
        Sleep(1);
    }
    if (t2) {
        TerminateThread(t2, 0);
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "dns t2 terminate join");
        CloseHandle(t2);
    }
    InterlockedExchange(&g_stop_dns, 1);
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "dns t1 join");
        CloseHandle(t1);
    }
    struct addrinfo *ai = NULL;
    int rc = g_pgetaddrinfo("localhost", "80", NULL, &ai);
    CHECK(rc == 0 && ai != NULL, "H79-DLK-03 post-term getaddrinfo rc=%d", rc);
    if (ai) g_pfreeaddrinfo(ai);
}

/* =========================================================================
 * 5. H79-DLK-04: pipe IOCP relay under SuspendThread
 * ========================================================================= */
static DWORD WINAPI pipe_iocp_worker(LPVOID p)
{
    WCHAR name[128];
    swprintf(name, 128, L"\\\\.\\pipe\\h79_pipe_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)(uintptr_t)p);
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    if (srv == INVALID_HANDLE_VALUE) return 1;
    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 1, 0);
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (cli != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        const char msg[] = "h79";
        DWORD wr = 0;
        WriteFile(cli, msg, 3, &wr, &ov);
        WaitForSingleObject(ov.hEvent, 2000);
        CloseHandle(ov.hEvent);
        CloseHandle(cli);
    }
    if (iocp) CloseHandle(iocp);
    CloseHandle(srv);
    return 0;
}

static void test_h79_pipe(void)
{
    for (int i = 0; i < 6; i++) {
        HANDLE th = CreateThread(NULL, 0, pipe_iocp_worker, (void *)(uintptr_t)i, 0, NULL);
        if (th) {
            SuspendThread(th);
            Sleep(1);
            ResumeThread(th);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "H79-DLK-04 pipe worker %d join", i);
            CloseHandle(th);
        }
    }
}

/* =========================================================================
 * 6. H79-DLK-05: SetThreadExecutionState & midiOutOpen under SuspendThread
 * ========================================================================= */
static volatile LONG g_stop_pwr = 0;
static DWORD WINAPI power_pulse_worker(LPVOID p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_stop_pwr, 0, 0)) {
        SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    }
    return 0;
}

static void test_h79_power_and_midi(void)
{
    InterlockedExchange(&g_stop_pwr, 0);
    HANDLE t1 = CreateThread(NULL, 0, power_pulse_worker, NULL, 0, NULL);
    for (int i = 0; i < 10; i++) {
        if (t1) {
            SuspendThread(t1);
            DWORD prev = SetThreadExecutionState(ES_SYSTEM_REQUIRED);
            CHECK(prev != 0, "H79-DLK-05 SetThreadExecutionState while suspended");
            ResumeThread(t1);
        }
        Sleep(1);
    }
    InterlockedExchange(&g_stop_pwr, 1);
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "power worker join");
        CloseHandle(t1);
    }

    HMODULE hMm = LoadLibraryA("winmm.dll");
    if (hMm) {
        typedef MMRESULT (WINAPI *PFN_midiOutOpen)(LPHMIDIOUT, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *PFN_midiOutClose)(HMIDIOUT);
        typedef MCIERROR (WINAPI *PFN_mciSendCommandW)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR);
        PFN_midiOutOpen pOpen = (PFN_midiOutOpen)GetProcAddress(hMm, "midiOutOpen");
        PFN_midiOutClose pClose = (PFN_midiOutClose)GetProcAddress(hMm, "midiOutClose");
        PFN_mciSendCommandW pMci = (PFN_mciSendCommandW)GetProcAddress(hMm, "mciSendCommandW");
        if (pOpen && pClose) {
            HMIDIOUT hm = NULL;
            MMRESULT mr = pOpen(&hm, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
            if (mr == MMSYSERR_NOERROR && hm) pClose(hm);
        }
        /* H79-DLK-07: winmm_mci send_command MCI_OPEN with hoisted os_undo */
        if (pMci) {
            MCI_OPEN_PARMSW op = { 0 };
            op.lpstrDeviceType = L"h79_nonexistent_device";
            MCIERROR me = pMci(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)&op);
            CHECK(me != 0, "H79-DLK-07 mciSendCommandW MCI_OPEN invalid type");
        }
    }
}

/* =========================================================================
 * 7. H79-DLK-06: ntdll_vm AweWaitGuard::wait under SuspendThread
 * ========================================================================= */
typedef struct {
    void *va;
    ULONG_PTR pfn;
    volatile LONG stop;
} H79_AWE_CTX;

static DWORD WINAPI awe_map_worker(LPVOID p)
{
    H79_AWE_CTX *c = (H79_AWE_CTX *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        MapUserPhysicalPages(c->va, 1, &c->pfn);
        MapUserPhysicalPages(c->va, 1, NULL);
    }
    return 0;
}

static void test_h79_awe(void)
{
    ULONG_PTR npages = 1;
    ULONG_PTR pfn = 0;
    if (!AllocateUserPhysicalPages(GetCurrentProcess(), &npages, &pfn) || npages != 1)
        return; /* privilege/env without AWE */
    void *va = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(va != NULL, "VirtualAlloc MEM_PHYSICAL");
    if (va) {
        H79_AWE_CTX ctx = { va, pfn, 0 };
        HANDLE t1 = CreateThread(NULL, 0, awe_map_worker, &ctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, awe_map_worker, &ctx, 0, NULL);
        for (int i = 0; i < 12; i++) {
            if (t1) {
                SuspendThread(t1);
                Sleep(1);
                ResumeThread(t1);
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        if (t1) { CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "H79-DLK-06 awe t1 join"); CloseHandle(t1); }
        if (t2) { CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "H79-DLK-06 awe t2 join"); CloseHandle(t2); }
        MapUserPhysicalPages(va, 1, NULL);
        VirtualFree(va, 0, MEM_RELEASE);
    }
    FreeUserPhysicalPages(GetCurrentProcess(), &npages, &pfn);
}

/* =========================================================================
 * 8. H79-DLK-07 (rtworkq & loader) & H79-DLK-09 (dirwatch root removed)
 * ========================================================================= */
static void WINAPI h79_rtwq_periodic_cb(void *ctx)
{
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_h79_rtworkq_and_dirwatch(void)
{
    HMODULE hRt = LoadLibraryA("rtworkq.dll");
    if (hRt) {
        typedef HRESULT (WINAPI *PFN_Startup)(void);
        typedef HRESULT (WINAPI *PFN_Shutdown)(void);
        typedef HRESULT (WINAPI *PFN_AddPer)(void (WINAPI *)(void *), void *, DWORD *);
        typedef HRESULT (WINAPI *PFN_RemPer)(DWORD);
        PFN_Startup pStart = (PFN_Startup)GetProcAddress(hRt, "RtwqStartup");
        PFN_Shutdown pStop = (PFN_Shutdown)GetProcAddress(hRt, "RtwqShutdown");
        PFN_AddPer pAdd = (PFN_AddPer)GetProcAddress(hRt, "RtwqAddPeriodicCallback");
        PFN_RemPer pRem = (PFN_RemPer)GetProcAddress(hRt, "RtwqRemovePeriodicCallback");
        if (pStart && pStop && pAdd && pRem && SUCCEEDED(pStart())) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD key = 0;
            if (SUCCEEDED(pAdd(h79_rtwq_periodic_cb, ev, &key))) {
                WaitForSingleObject(ev, 200);
                pRem(key);
            }
            CHECK(SUCCEEDED(pStop()), "H79-DLK-07 RtwqShutdown");
            CloseHandle(ev);
        }
    }

    /* H79-DLK-09: dirwatch root_removed -> deliver_locked */
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsh79_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    if (CreateDirectoryW(dir, NULL)) {
        HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING,
                                  FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hDir != INVALID_HANDLE_VALUE, "H79-DLK-09 open dirwatch dir");
        if (hDir != INVALID_HANDLE_VALUE) {
            BYTE buf[512];
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            BOOL rdc = ReadDirectoryChangesW(hDir, buf, sizeof(buf), FALSE,
                                             FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            CHECK(rdc || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW armed");
            CHECK(RemoveDirectoryW(dir), "H79-DLK-09 RemoveDirectoryW watched root");
            CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0,
                  "H79-DLK-09 dirwatch root_removed completion");
            CloseHandle(ov.hEvent);
            CloseHandle(hDir);
        }
        RemoveDirectoryW(dir);
    }
}

/* =========================================================================
 * 9. H79-DLK-08: comsvcs CoCreateActivity / AsynchronousCall
 * ========================================================================= */
static const GUID H79_CLSID_CServiceConfig = { 0xECABB0C8, 0x7F19, 0x11D2, { 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A } };
static const GUID H79_IID_IServiceActivity = { 0x67532E0C, 0x9E2F, 0x4450, { 0xAB, 0x41, 0x78, 0x75, 0x3E, 0x56, 0x91, 0x0B } };

typedef struct H79SvcCall H79SvcCall;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H79SvcCall *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(H79SvcCall *);
    ULONG (WINAPI *Release)(H79SvcCall *);
    HRESULT (WINAPI *OnCall)(H79SvcCall *);
} H79SvcCallVtbl;

struct H79SvcCall {
    const H79SvcCallVtbl *vtbl;
    volatile LONG refs;
    HANDLE ev;
};

static HRESULT WINAPI h79_sc_qi(H79SvcCall *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI h79_sc_addref(H79SvcCall *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI h79_sc_release(H79SvcCall *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI h79_sc_oncall(H79SvcCall *self)
{
    SetEvent(self->ev);
    return S_OK;
}
static const H79SvcCallVtbl g_h79_sc_vtbl = { h79_sc_qi, h79_sc_addref, h79_sc_release, h79_sc_oncall };

static void test_h79_comsvcs(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HMODULE hCom = LoadLibraryA("comsvcs.dll");
    if (!hOle || !hCom) return;
    typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
    typedef void (WINAPI *PFN_CoUninit)(void);
    typedef HRESULT (WINAPI *PFN_CoCreateInst)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *PFN_CoCreateActivity)(void *, const GUID *, void **);
    PFN_CoInitEx pInit = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
    PFN_CoUninit pUninit = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
    PFN_CoCreateInst pCCI = (PFN_CoCreateInst)GetProcAddress(hOle, "CoCreateInstance");
    PFN_CoCreateActivity pCCA = (PFN_CoCreateActivity)GetProcAddress(hCom, "CoCreateActivity");
    if (!pInit || !pUninit || !pCCI || !pCCA) return;

    static const GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (FAILED(pInit(NULL, COINIT_MULTITHREADED))) return;
    void *cfg = NULL;
    if (SUCCEEDED(pCCI(&H79_CLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &iid_unk, &cfg)) && cfg) {
        void *act = NULL;
        if (SUCCEEDED(pCCA(cfg, &H79_IID_IServiceActivity, &act)) && act) {
            H79SvcCall sc = { &g_h79_sc_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
            typedef HRESULT (WINAPI *PFN_AsyncCall)(void *, void *);
            typedef ULONG (WINAPI *PFN_Rel)(void *);
            void **avt = *(void ***)act;
            HRESULT hr = ((PFN_AsyncCall)avt[4])(act, &sc);
            CHECK(SUCCEEDED(hr), "H79-DLK-08 IServiceActivity::AsynchronousCall hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                CHECK(WaitForSingleObject(sc.ev, 3000) == WAIT_OBJECT_0, "H79-DLK-08 async_worker OnCall wait");
            }
            ((PFN_Rel)avt[2])(act);
            /* Wait briefly for async_worker Release() to return sc.refs to 1 */
            for (int i = 0; i < 100 && InterlockedCompareExchange(&sc.refs, 0, 0) > 1; i++) Sleep(5);
            CHECK(InterlockedCompareExchange(&sc.refs, 0, 0) == 1, "H79-DLK-08 async_worker released sc (refs=%ld)", (long)sc.refs);
            CloseHandle(sc.ev);
        }
        typedef ULONG (WINAPI *PFN_Rel)(void *);
        void **cvt = *(void ***)cfg;
        ((PFN_Rel)cvt[2])(cfg);
    }
    pUninit();
}

int main(void)
{
    test_h79_dnsapi();
    test_h79_iphlpapi();
    test_h79_file_ads_sf();
    test_h79_ws2_dns_sf();
    test_h79_pipe();
    test_h79_power_and_midi();
    test_h79_awe();
    test_h79_rtworkq_and_dirwatch();
    test_h79_comsvcs();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H79_P0_DLK_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H79_P0_DLK_1440 OK\n");
    return 0;
}
