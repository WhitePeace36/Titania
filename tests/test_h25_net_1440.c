/*
 * Bug Hunt 25 Networking & Security regression test (test_h25_net_1440), dual-arch:
 *   1. P0 crypto_ncrypt.inc     TerminateThread + SEH unwind inside NCRYPT_ALLOC_PARA::pfnAlloc
 *   2. P0 iphlpapi.cpp          TerminateThread inside NotifyIpInterfaceChange initial callback (no cross-thread tt_pin_drop TLS corruption)
 *   3. P1 iphlpapi.cpp          Unprobed guest pointers across 18+ IP Helper APIs + SetBlockRoutes >4096 cap removed
 *   4. P1 rpcrt4_ext.cpp        TowerConstruct, RpcBindingInqAuthInfoExA/W, RpcIfInqId, RpcMgmtInqStats/Free, RpcNetworkInqProtseqsA/W/Free probes
 *   5. P1 wlanapi.cpp           7 Wlan* output pointer probes + >1024 concurrent handle cap removed
 *   6. P1/P2 wldap32.cpp        LDAP_OPT_SEND_TIMEOUT >300 s accepted without clamping
 *   7. P1 httpapi.cpp           HTTP.sys init/queue smoke
 *   8. P2 activeds / crypt_sip  ADsOpenObject password wipe on early failure + CryptSIPRetrieveSubjectGuid
 *   9. P2 snmp_net_ext.cpp      SNMP/Cluster/Query artificial caps removed + SetClusterServiceAccountPassword wipe
 *  10. P2 dhcpcsvc / winscard / winbio / security_aclapi / advapi32_etw_elf_reg / crypto.cpp caps & TLS 1.3 HKDF
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002501u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

static void *g_ro_page = NULL;
static void *g_unmapped = NULL;

static void init_probe_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc RO page");
    memset(g_ro_page, 0, 65536);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 65536, PAGE_READONLY, &oldp), "VirtualProtect RO");
    g_unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_unmapped != NULL, "VirtualAlloc unmapped");
}

/* ================================================================== 1. P0 crypto_ncrypt.inc */
typedef void *(WINAPI *PFN_NCRYPT_ALLOC)(SIZE_T);
typedef void (WINAPI *PFN_NCRYPT_FREE)(void *);
typedef struct {
    DWORD cbSize;
    PFN_NCRYPT_ALLOC pfnAlloc;
    PFN_NCRYPT_FREE pfnFree;
} NCRYPT_ALLOC_PARA_T;

typedef LONG (WINAPI *PFN_NCryptCreateProtectionDescriptor)(LPCWSTR, DWORD, void **);
typedef LONG (WINAPI *PFN_NCryptCloseProtectionDescriptor)(void *);
typedef LONG (WINAPI *PFN_NCryptGetProtectionDescriptorInfo)(void *, const NCRYPT_ALLOC_PARA_T *, DWORD, void **);
typedef LONG (WINAPI *PFN_NCryptProtectSecret)(void *, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, HWND, BYTE **, ULONG *);
typedef LONG (WINAPI *PFN_NCryptUnprotectSecret)(void **, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, HWND, BYTE **, ULONG *);

static HANDLE g_nc_entered = NULL;
static void *WINAPI nc_block_alloc(SIZE_T n)
{
    (void)n;
    SetEvent(g_nc_entered);
    Sleep(30000);
    return NULL;
}
static void *WINAPI nc_raise_alloc(SIZE_T n)
{
    (void)n;
    raise_it();
    return NULL;
}
static void WINAPI nc_free_fn(void *p) { LocalFree(p); }

typedef struct {
    int mode; /* 0 = GetInfo, 1 = Protect, 2 = Unprotect */
    void *hdesc;
    const BYTE *blob;
    ULONG cb_blob;
    PFN_NCryptGetProtectionDescriptorInfo pGetInfo;
    PFN_NCryptProtectSecret pProtect;
    PFN_NCryptUnprotectSecret pUnprotect;
} NcThreadArg;

static DWORD WINAPI nc_term_worker(void *arg)
{
    NcThreadArg *a = (NcThreadArg *)arg;
    NCRYPT_ALLOC_PARA_T mp = { sizeof(mp), nc_block_alloc, nc_free_fn };
    if (a->mode == 0) {
        void *info = NULL;
        a->pGetInfo(a->hdesc, &mp, 1, &info);
    } else if (a->mode == 1) {
        static const BYTE sec[] = "hunt25-secret-data";
        BYTE *out = NULL; ULONG cb = 0;
        a->pProtect(a->hdesc, 0, sec, (ULONG)sizeof(sec), &mp, NULL, &out, &cb);
    } else {
        void *d2 = NULL; BYTE *out = NULL; ULONG cb = 0;
        a->pUnprotect(&d2, 0, a->blob, a->cb_blob, &mp, NULL, &out, &cb);
    }
    return 0;
}

static void nc_seh_fn(void *arg)
{
    NcThreadArg *a = (NcThreadArg *)arg;
    NCRYPT_ALLOC_PARA_T mp = { sizeof(mp), nc_raise_alloc, nc_free_fn };
    if (a->mode == 0) {
        void *info = NULL;
        a->pGetInfo(a->hdesc, &mp, 1, &info);
    } else if (a->mode == 1) {
        static const BYTE sec[] = "hunt25-seh-secret";
        BYTE *out = NULL; ULONG cb = 0;
        a->pProtect(a->hdesc, 0, sec, (ULONG)sizeof(sec), &mp, NULL, &out, &cb);
    } else {
        void *d2 = NULL; BYTE *out = NULL; ULONG cb = 0;
        a->pUnprotect(&d2, 0, a->blob, a->cb_blob, &mp, NULL, &out, &cb);
    }
}

static void test_ncrypt_unwind(void)
{
    HMODULE h = LoadLibraryA("ncrypt.dll");
    CHECK(h != NULL, "load ncrypt.dll");
    if (!h) return;
    PFN_NCryptCreateProtectionDescriptor pCreate = (PFN_NCryptCreateProtectionDescriptor)GetProcAddress(h, "NCryptCreateProtectionDescriptor");
    PFN_NCryptCloseProtectionDescriptor pClose = (PFN_NCryptCloseProtectionDescriptor)GetProcAddress(h, "NCryptCloseProtectionDescriptor");
    PFN_NCryptGetProtectionDescriptorInfo pGetInfo = (PFN_NCryptGetProtectionDescriptorInfo)GetProcAddress(h, "NCryptGetProtectionDescriptorInfo");
    PFN_NCryptProtectSecret pProtect = (PFN_NCryptProtectSecret)GetProcAddress(h, "NCryptProtectSecret");
    PFN_NCryptUnprotectSecret pUnprotect = (PFN_NCryptUnprotectSecret)GetProcAddress(h, "NCryptUnprotectSecret");
    CHECK(pCreate && pClose && pGetInfo && pProtect && pUnprotect, "ncrypt DPAPI-NG exports");
    if (!pCreate || !pClose || !pGetInfo || !pProtect || !pUnprotect) return;

    void *hdesc = NULL;
    LONG rc = pCreate(L"LOCAL=user", 0, &hdesc);
    CHECK(rc == 0 && hdesc != NULL, "NCryptCreateProtectionDescriptor rc=0x%lx", (unsigned long)rc);
    if (rc != 0 || !hdesc) return;

    static const BYTE msg[] = "top-secret-hunt25";
    BYTE *blob = NULL; ULONG cb_blob = 0;
    rc = pProtect(hdesc, 0, msg, (ULONG)sizeof(msg), NULL, NULL, &blob, &cb_blob);
    CHECK(rc == 0 && blob != NULL && cb_blob > 0, "NCryptProtectSecret baseline rc=0x%lx", (unsigned long)rc);

    g_nc_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int mode = 0; mode < 3; mode++) {
        NcThreadArg arg = { mode, hdesc, blob, cb_blob, pGetInfo, pProtect, pUnprotect };
        CHECK(unwinds(nc_seh_fn, &arg), "ncrypt SEH unwind mode=%d", mode);

        ResetEvent(g_nc_entered);
        HANDLE th = CreateThread(NULL, 0, nc_term_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread nc mode=%d", mode);
        DWORD wr = WaitForSingleObject(g_nc_entered, 3000);
        CHECK(wr == WAIT_OBJECT_0, "nc worker entered pfnAlloc mode=%d wr=%lu", mode, (unsigned long)wr);
        CHECK(TerminateThread(th, 99), "TerminateThread nc mode=%d", mode);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "nc worker exited mode=%d", mode);
        CloseHandle(th);
    }
    CloseHandle(g_nc_entered);

    /* Verify heap & DPAPI-NG still healthy after TerminateThread unwinds */
    BYTE *plain = NULL; ULONG cb_plain = 0;
    rc = pUnprotect(NULL, 0, blob, cb_blob, NULL, NULL, &plain, &cb_plain);
    CHECK(rc == 0 && cb_plain == sizeof(msg) && memcmp(plain, msg, sizeof(msg)) == 0,
          "NCryptUnprotectSecret post-term rc=0x%lx", (unsigned long)rc);
    if (plain) LocalFree(plain);
    if (blob) LocalFree(blob);
    pClose(hdesc);
}

/* ================================================================== 2 & 3. P0/P1/P2 iphlpapi.cpp */
typedef void (WINAPI *PFN_IP_IF_CB)(void *ctx, void *row, int type);
typedef DWORD (WINAPI *PFN_NotifyIpInterfaceChange)(USHORT, PFN_IP_IF_CB, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *PFN_CancelMibChangeNotify2)(HANDLE);

static HANDLE g_ip_cb_entered = NULL;
static void WINAPI ip_block_cb(void *ctx, void *row, int type)
{
    (void)ctx; (void)row; (void)type;
    SetEvent(g_ip_cb_entered);
    Sleep(30000);
}

typedef struct {
    PFN_NotifyIpInterfaceChange pNotify;
    HANDLE hNotif;
} IpTermArg;

static DWORD WINAPI ip_term_worker(void *arg)
{
    IpTermArg *a = (IpTermArg *)arg;
    a->pNotify(AF_UNSPEC, ip_block_cb, NULL, TRUE, &a->hNotif);
    return 0;
}

static void WINAPI ip_noop_cb(void *ctx, void *row, int type)
{
    (void)ctx; (void)row; (void)type;
}

static void test_iphlpapi(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "load iphlpapi.dll");
    if (!h) return;

    /* P0: TerminateThread inside NotifyIpInterfaceChange initial callback must not corrupt terminator's tt_pins */
    PFN_NotifyIpInterfaceChange pNotify = (PFN_NotifyIpInterfaceChange)GetProcAddress(h, "NotifyIpInterfaceChange");
    PFN_CancelMibChangeNotify2 pCancel = (PFN_CancelMibChangeNotify2)GetProcAddress(h, "CancelMibChangeNotify2");
    if (pNotify && pCancel) {
        g_ip_cb_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
        IpTermArg arg = { pNotify, NULL };
        HANDLE th = CreateThread(NULL, 0, ip_term_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread ip_term_worker");
        DWORD wr = WaitForSingleObject(g_ip_cb_entered, 3000);
        CHECK(wr == WAIT_OBJECT_0, "ip_term_worker entered initial cb wr=%lu", (unsigned long)wr);
        CHECK(TerminateThread(th, 77), "TerminateThread ip_term_worker");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ip_term_worker exited");
        CloseHandle(th);
        CloseHandle(g_ip_cb_entered);
        if (arg.hNotif) {
            DWORD crc = pCancel(arg.hNotif);
            CHECK(crc == NO_ERROR, "CancelMibChangeNotify2 after TerminateThread rc=%lu", (unsigned long)crc);
        }
        /* Terminator thread can still register & cancel cleanly */
        HANDLE h2 = NULL;
        DWORD r2 = pNotify(AF_UNSPEC, ip_noop_cb, NULL, TRUE, &h2);
        CHECK(r2 == NO_ERROR && h2 != NULL, "terminator NotifyIpInterfaceChange rc=%lu", (unsigned long)r2);
        if (h2) CHECK(pCancel(h2) == NO_ERROR, "terminator CancelMibChangeNotify2");
    }

    /* P1: 18+ IP Helper APIs reject RO / unmapped pointers cleanly */
    ULONG big = 65536;
    DWORD r;
    {
        typedef ULONG (WINAPI *fn_t)(ULONG, ULONG, void *, void *, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetAdaptersAddresses");
        if (fn) {
            r = fn(AF_UNSPEC, 0, NULL, NULL, (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetAdaptersAddresses RO size=%lu", (unsigned long)r);
            r = fn(AF_UNSPEC, 0, NULL, g_ro_page, &big);
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_BUFFER_OVERFLOW || r == ERROR_NO_DATA,
                  "GetAdaptersAddresses RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetAdaptersInfo");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetAdaptersInfo RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big);
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NO_DATA, "GetAdaptersInfo RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void **);
        const char *tbl1[] = { "GetIfTable2", "GetIfStackTable", "GetInvertedIfStackTable" };
        for (size_t i = 0; i < sizeof(tbl1) / sizeof(tbl1[0]); i++) {
            fn_t fn = (fn_t)GetProcAddress(h, tbl1[i]);
            if (fn) {
                r = fn((void **)g_ro_page);
                CHECK(r == ERROR_INVALID_PARAMETER, "%s RO=%lu", tbl1[i], (unsigned long)r);
                r = fn((void **)g_unmapped);
                CHECK(r == ERROR_INVALID_PARAMETER, "%s unmapped=%lu", tbl1[i], (unsigned long)r);
            }
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIfEntry2");
        if (fn) {
            r = fn(g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIfEntry2 RO=%lu", (unsigned long)r);
            r = fn(g_unmapped);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIfEntry2 unmapped=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(DWORD *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetNumberOfInterfaces");
        if (fn) {
            r = fn((DWORD *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetNumberOfInterfaces RO=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetInterfaceInfo");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetInterfaceInfo RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetInterfaceInfo RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *, BOOL);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIpAddrTable");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpAddrTable RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpAddrTable RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetNetworkParams");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetNetworkParams RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetNetworkParams RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *, BOOL);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIfTable");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIfTable RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIfTable RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIfEntry");
        if (fn) {
            r = fn(g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIfEntry RO=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(LPCWSTR, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetAdapterIndex");
        if (fn) {
            ULONG idx = 0;
            r = fn((LPCWSTR)g_unmapped, &idx);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetAdapterIndex unmapped name=%lu", (unsigned long)r);
            r = fn(L"lo", (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetAdapterIndex RO idx=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *, BOOL);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIpForwardTable");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpForwardTable RO size=%lu", (unsigned long)r);
            big = 65536;
            r = fn(g_ro_page, &big, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpForwardTable RO buf=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG *, BOOL);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIpNetTable");
        if (fn) {
            r = fn(NULL, (ULONG *)g_ro_page, FALSE);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpNetTable RO size=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(ULONG, void **);
        const char *tbl2[] = { "GetIpForwardTable2", "GetUnicastIpAddressTable", "GetAnycastIpAddressTable", "GetIpInterfaceTable", "GetMulticastIpAddressTable" };
        for (size_t i = 0; i < sizeof(tbl2) / sizeof(tbl2[0]); i++) {
            fn_t fn = (fn_t)GetProcAddress(h, tbl2[i]);
            if (fn) {
                r = fn(AF_INET, (void **)g_ro_page);
                CHECK(r == ERROR_INVALID_PARAMETER, "%s RO=%lu", tbl2[i], (unsigned long)r);
            }
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIpInterfaceEntry");
        if (fn) {
            r = fn(g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIpInterfaceEntry RO=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *, ULONG);
        const char *st_fns[] = { "GetIpStatisticsEx", "GetTcpStatisticsEx", "GetUdpStatisticsEx", "GetIcmpStatisticsEx" };
        for (size_t i = 0; i < sizeof(st_fns) / sizeof(st_fns[0]); i++) {
            fn_t fn = (fn_t)GetProcAddress(h, st_fns[i]);
            if (fn) {
                r = fn(g_ro_page, AF_INET);
                CHECK(r == ERROR_INVALID_PARAMETER, "%s RO=%lu", st_fns[i], (unsigned long)r);
            }
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(void *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetIcmpStatistics");
        if (fn) {
            r = fn(g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetIcmpStatistics RO=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(LPCWSTR, DWORD, void *, USHORT *, BYTE *);
        fn_t fn = (fn_t)GetProcAddress(h, "ParseNetworkString");
        if (fn) {
            r = fn((LPCWSTR)g_unmapped, 0xFFFF, NULL, NULL, NULL);
            CHECK(r == ERROR_INVALID_PARAMETER, "ParseNetworkString unmapped str=%lu", (unsigned long)r);
            r = fn(L"127.0.0.1", 0xFFFF, g_ro_page, NULL, NULL);
            CHECK(r == ERROR_INVALID_PARAMETER, "ParseNetworkString RO info=%lu", (unsigned long)r);
        }
    }
    {
        typedef DWORD (WINAPI *fn_t)(ULONG, void *, ULONG *);
        fn_t fn = (fn_t)GetProcAddress(h, "GetPerAdapterInfo");
        if (fn) {
            r = fn(1, NULL, (ULONG *)g_ro_page);
            CHECK(r == ERROR_INVALID_PARAMETER, "GetPerAdapterInfo RO size=%lu", (unsigned long)r);
        }
    }

    /* P2: SetBlockRoutes >4096 cap removed */
    {
        typedef DWORD (WINAPI *fn_t)(void *, DWORD, DWORD);
        fn_t fn = (fn_t)GetProcAddress(h, "SetBlockRoutes");
        if (fn) {
            size_t cnt = 4200;
            void *routes = calloc(cnt, 56);
            CHECK(routes != NULL, "calloc routes");
            if (routes) {
                r = fn(routes, (DWORD)cnt, 0);
                CHECK(r == NO_ERROR, "SetBlockRoutes(4200) rc=%lu", (unsigned long)r);
                fn(NULL, 0, 0);
                free(routes);
            }
        }
    }
}

/* ================================================================== 4. P1 rpcrt4_ext.cpp */
static void test_rpcrt4(void)
{
    HMODULE h = LoadLibraryA("rpcrt4.dll");
    CHECK(h != NULL, "load rpcrt4.dll");
    if (!h) return;

    LONG r;
    {
        typedef LONG (WINAPI *fn_t)(const void *, const void *, const char *, const char *, const char *, void **);
        fn_t fn = (fn_t)GetProcAddress(h, "TowerConstruct");
        if (fn) {
            r = fn(NULL, NULL, "ncacn_ip_tcp", "135", "127.0.0.1", (void **)g_ro_page);
            CHECK(r == 87 /* RPC_S_INVALID_ARG */, "TowerConstruct RO out=%ld", (long)r);
            void *twr = NULL;
            r = fn(g_unmapped, NULL, "ncacn_ip_tcp", "135", "127.0.0.1", &twr);
            CHECK(r == 87, "TowerConstruct unmapped obj=%ld", (long)r);
            r = fn(NULL, NULL, (const char *)g_unmapped, "135", "127.0.0.1", &twr);
            CHECK(r == 87, "TowerConstruct unmapped protseq=%ld", (long)r);
            r = fn(NULL, NULL, "ncacn_ip_tcp", (const char *)g_unmapped, "127.0.0.1", &twr);
            CHECK(r == 87, "TowerConstruct unmapped ep=%ld", (long)r);
            r = fn(NULL, NULL, "ncacn_ip_tcp", "135", (const char *)g_unmapped, &twr);
            CHECK(r == 87, "TowerConstruct unmapped addr=%ld", (long)r);
            r = fn(NULL, NULL, "ncacn_ip_tcp", "135", "127.0.0.1", &twr);
            CHECK(r == 0 && twr != NULL, "TowerConstruct valid rc=%ld", (long)r);
            if (twr) HeapFree(GetProcessHeap(), 0, twr);
        }
    }
    {
        typedef LONG (WINAPI *fn_t)(void *, void **, ULONG *, ULONG *, void **, ULONG *, ULONG, void *);
        fn_t fnA = (fn_t)GetProcAddress(h, "RpcBindingInqAuthInfoExA");
        fn_t fnW = (fn_t)GetProcAddress(h, "RpcBindingInqAuthInfoExW");
        if (fnA) {
            r = fnA(NULL, (void **)g_ro_page, NULL, NULL, NULL, NULL, 0, NULL);
            CHECK(r == 87, "RpcBindingInqAuthInfoExA RO=%ld", (long)r);
        }
        if (fnW) {
            r = fnW(NULL, (void **)g_ro_page, NULL, NULL, NULL, NULL, 0, NULL);
            CHECK(r == 87, "RpcBindingInqAuthInfoExW RO=%ld", (long)r);
        }
    }
    {
        typedef LONG (WINAPI *fn_t)(const void *, void *);
        fn_t fn = (fn_t)GetProcAddress(h, "RpcIfInqId");
        if (fn) {
            BYTE idbuf[32];
            r = fn(g_unmapped, idbuf);
            CHECK(r == 87, "RpcIfInqId unmapped in=%ld", (long)r);
            r = fn(idbuf, g_ro_page);
            CHECK(r == 87, "RpcIfInqId RO out=%ld", (long)r);
        }
    }
    {
        typedef LONG (WINAPI *fn_inq_t)(void *, void **);
        typedef LONG (WINAPI *fn_free_t)(void **);
        fn_inq_t fnInq = (fn_inq_t)GetProcAddress(h, "RpcMgmtInqStats");
        fn_free_t fnFree = (fn_free_t)GetProcAddress(h, "RpcMgmtStatsVectorFree");
        if (fnInq && fnFree) {
            r = fnInq(NULL, (void **)g_ro_page);
            CHECK(r == 87, "RpcMgmtInqStats RO=%ld", (long)r);
            r = fnFree((void **)g_ro_page);
            CHECK(r == 87, "RpcMgmtStatsVectorFree RO=%ld", (long)r);
            void *st = NULL;
            r = fnInq(NULL, &st);
            CHECK(r == 0 && st != NULL, "RpcMgmtInqStats valid=%ld", (long)r);
            if (st) CHECK(fnFree(&st) == 0 && st == NULL, "RpcMgmtStatsVectorFree valid");
        }
    }
    {
        typedef LONG (WINAPI *fn_t)(void **);
        fn_t fnInqA = (fn_t)GetProcAddress(h, "RpcNetworkInqProtseqsA");
        fn_t fnInqW = (fn_t)GetProcAddress(h, "RpcNetworkInqProtseqsW");
        fn_t fnFreeA = (fn_t)GetProcAddress(h, "RpcProtseqVectorFreeA");
        fn_t fnFreeW = (fn_t)GetProcAddress(h, "RpcProtseqVectorFreeW");
        if (fnInqA && fnFreeA) {
            CHECK(fnInqA((void **)g_ro_page) == 87, "RpcNetworkInqProtseqsA RO");
            CHECK(fnFreeA((void **)g_ro_page) == 87, "RpcProtseqVectorFreeA RO");
            void *v = NULL;
            CHECK(fnInqA(&v) == 0 && v != NULL, "RpcNetworkInqProtseqsA valid");
            if (v) CHECK(fnFreeA(&v) == 0 && v == NULL, "RpcProtseqVectorFreeA valid");
        }
        if (fnInqW && fnFreeW) {
            CHECK(fnInqW((void **)g_ro_page) == 87, "RpcNetworkInqProtseqsW RO");
            CHECK(fnFreeW((void **)g_ro_page) == 87, "RpcProtseqVectorFreeW RO");
            void *v = NULL;
            CHECK(fnInqW(&v) == 0 && v != NULL, "RpcNetworkInqProtseqsW valid");
            if (v) CHECK(fnFreeW(&v) == 0 && v == NULL, "RpcProtseqVectorFreeW valid");
        }
    }
}

/* ================================================================== 5. P1 wlanapi.cpp */
static void test_wlanapi(void)
{
    HMODULE h = LoadLibraryA("wlanapi.dll");
    CHECK(h != NULL, "load wlanapi.dll");
    if (!h) return;

    typedef DWORD (WINAPI *PFN_Open)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *PFN_Close)(HANDLE, void *);
    typedef DWORD (WINAPI *PFN_Enum)(HANDLE, void *, void **);
    typedef DWORD (WINAPI *PFN_QueryIf)(HANDLE, const GUID *, DWORD, void *, DWORD *, void **, DWORD *);
    typedef DWORD (WINAPI *PFN_Cap)(HANDLE, const GUID *, void *, void **);
    typedef DWORD (WINAPI *PFN_QueryAC)(HANDLE, DWORD, void *, DWORD *, void **, DWORD *);
    typedef DWORD (WINAPI *PFN_Avail)(HANDLE, const GUID *, DWORD, void *, void **);
    typedef DWORD (WINAPI *PFN_ProfList)(HANDLE, const GUID *, void *, void **);
    typedef void  (WINAPI *PFN_Free)(void *);

    PFN_Open pOpen = (PFN_Open)GetProcAddress(h, "WlanOpenHandle");
    PFN_Close pClose = (PFN_Close)GetProcAddress(h, "WlanCloseHandle");
    PFN_Enum pEnum = (PFN_Enum)GetProcAddress(h, "WlanEnumInterfaces");
    PFN_QueryIf pQIf = (PFN_QueryIf)GetProcAddress(h, "WlanQueryInterface");
    PFN_Cap pCap = (PFN_Cap)GetProcAddress(h, "WlanGetInterfaceCapability");
    PFN_QueryAC pQAC = (PFN_QueryAC)GetProcAddress(h, "WlanQueryAutoConfigParameter");
    PFN_Avail pAv1 = (PFN_Avail)GetProcAddress(h, "WlanGetAvailableNetworkList");
    PFN_Avail pAv2 = (PFN_Avail)GetProcAddress(h, "WlanGetAvailableNetworkList2");
    PFN_ProfList pProf = (PFN_ProfList)GetProcAddress(h, "WlanGetProfileList");
    PFN_Free pFree = (PFN_Free)GetProcAddress(h, "WlanFreeMemory");
    CHECK(pOpen && pClose && pEnum && pQIf && pCap && pQAC && pAv1 && pAv2 && pProf && pFree, "wlanapi exports");
    if (!pOpen || !pClose) return;

    DWORD neg = 0;
    HANDLE hc = NULL;
    DWORD r = pOpen(2, NULL, &neg, &hc);
    CHECK(r == ERROR_SUCCESS && hc != NULL, "WlanOpenHandle rc=%lu", (unsigned long)r);
    if (r == ERROR_SUCCESS && hc) {
        GUID g = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
        DWORD dsz = 0; void *pdata = NULL;
        CHECK(pEnum(hc, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanEnumInterfaces RO");
        CHECK(pQIf(hc, &g, 6, NULL, (DWORD *)g_ro_page, &pdata, NULL) == ERROR_INVALID_PARAMETER, "WlanQueryInterface RO sz");
        CHECK(pQIf(hc, &g, 6, NULL, &dsz, (void **)g_ro_page, NULL) == ERROR_INVALID_PARAMETER, "WlanQueryInterface RO data");
        CHECK(pCap(hc, &g, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanGetInterfaceCapability RO");
        CHECK(pQAC(hc, 2, NULL, (DWORD *)g_ro_page, &pdata, NULL) == ERROR_INVALID_PARAMETER, "WlanQueryAutoConfigParameter RO sz");
        CHECK(pQAC(hc, 2, NULL, &dsz, (void **)g_ro_page, NULL) == ERROR_INVALID_PARAMETER, "WlanQueryAutoConfigParameter RO data");
        CHECK(pQAC(hc, 2, NULL, &dsz, &pdata, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanQueryAutoConfigParameter RO vtype");
        CHECK(pAv1(hc, &g, 0, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanGetAvailableNetworkList RO");
        CHECK(pAv2(hc, &g, 0, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanGetAvailableNetworkList2 RO");
        CHECK(pProf(hc, &g, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanGetProfileList RO");
        pClose(hc, NULL);
    }

    /* >1024 handles cap removed */
    enum { N_HANDLES = 1100 };
    HANDLE *hs = (HANDLE *)calloc(N_HANDLES, sizeof(HANDLE));
    int opened = 0;
    for (int i = 0; i < N_HANDLES; i++) {
        DWORD nv = 0;
        if (pOpen(2, NULL, &nv, &hs[i]) == ERROR_SUCCESS && hs[i] != NULL) opened++;
        else break;
    }
    CHECK(opened == N_HANDLES, "WlanOpenHandle >1024 opened=%d", opened);
    if (opened == N_HANDLES) {
        void *list = NULL;
        DWORD er = pEnum(hs[N_HANDLES - 1], NULL, &list);
        CHECK(er == ERROR_SUCCESS && list != NULL, "WlanEnumInterfaces on handle #1099 rc=%lu", (unsigned long)er);
        if (list) pFree(list);
    }
    for (int i = 0; i < opened; i++) pClose(hs[i], NULL);
    free(hs);
}

/* ================================================================== 6 & 7. wldap32 & httpapi */
static void test_wldap32_and_httpapi(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    if (h) {
        typedef void *(__cdecl *PFN_InitA)(char *, ULONG);
        typedef ULONG (__cdecl *PFN_SetOpt)(void *, int, const void *);
        typedef ULONG (__cdecl *PFN_GetOpt)(void *, int, void *);
        typedef ULONG (__cdecl *PFN_Unbind)(void *);
        PFN_InitA pInit = (PFN_InitA)GetProcAddress(h, "ldap_initA");
        PFN_SetOpt pSet = (PFN_SetOpt)GetProcAddress(h, "ldap_set_option");
        PFN_GetOpt pGet = (PFN_GetOpt)GetProcAddress(h, "ldap_get_option");
        PFN_Unbind pUnb = (PFN_Unbind)GetProcAddress(h, "ldap_unbind");
        if (pInit && pSet && pGet && pUnb) {
            void *ld = pInit((char *)"127.0.0.1", 389);
            CHECK(ld != NULL, "ldap_initA");
            if (ld) {
                ULONG tv = 600; /* > 300s old clamp */
                ULONG r1 = pSet(ld, 0x42 /* LDAP_OPT_SEND_TIMEOUT */, &tv);
                ULONG got = 0;
                ULONG r2 = pGet(ld, 0x42, &got);
                CHECK(r1 == 0 && r2 == 0 && got == 600, "LDAP_OPT_SEND_TIMEOUT=600 r1=%lu r2=%lu got=%lu",
                      (unsigned long)r1, (unsigned long)r2, (unsigned long)got);
                pUnb(ld);
            }
        }
    }
    HMODULE hh = LoadLibraryA("httpapi.dll");
    if (hh) {
        typedef ULONG (WINAPI *PFN_Init)(DWORD, ULONG, void *);
        typedef ULONG (WINAPI *PFN_Term)(ULONG, void *);
        PFN_Init pI = (PFN_Init)GetProcAddress(hh, "HttpInitialize");
        PFN_Term pT = (PFN_Term)GetProcAddress(hh, "HttpTerminate");
        if (pI && pT) {
            DWORD ver = 2; /* HTTPAPI_VERSION_2: major=2, minor=0 */
            ULONG r = pI(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
            CHECK(r == NO_ERROR, "HttpInitialize rc=%lu", (unsigned long)r);
            if (r == NO_ERROR) pT(1, NULL);
        }
    }
}

/* ================================================================== 8. activeds & crypt_sip */
static void test_activeds_and_sip(void)
{
    HMODULE ha = LoadLibraryA("activeds.dll");
    if (ha) {
        typedef HRESULT (WINAPI *PFN_ADsOpenObject)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, REFIID, void **);
        PFN_ADsOpenObject pOpen = (PFN_ADsOpenObject)GetProcAddress(ha, "ADsOpenObject");
        if (pOpen) {
            GUID iid = { 0 };
            void *obj = (void *)(uintptr_t)0xdeadbeef;
            HRESULT hr = pOpen(L"NO_SUCH_PROVIDER_H25://test", L"user", L"secret_password_h25", 0, &iid, &obj);
            CHECK(FAILED(hr) && obj == NULL, "ADsOpenObject early-fail hr=0x%lx", (unsigned long)hr);
        }
    }
    HMODULE hc = LoadLibraryA("crypt32.dll");
    if (hc) {
        typedef BOOL (WINAPI *PFN_Sip)(LPCWSTR, HANDLE, GUID *);
        PFN_Sip pSip = (PFN_Sip)GetProcAddress(hc, "CryptSIPRetrieveSubjectGuid");
        if (pSip) {
            GUID g = { 0 };
            /* Non-existent file cleanly fails without leaking */
            CHECK(!pSip(L"C:\\definitely_no_such_h25_sip_file.bin", NULL, &g), "CryptSIPRetrieveSubjectGuid missing");
        }
    }
}

/* ================================================================== 9. P2 snmp_net_ext.cpp */
#pragma pack(push, 4)
typedef struct { UINT idLength; UINT *ids; } ASN_OID_T;
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } ASN_OCT_T;
typedef struct {
    BYTE asnType;
    union {
        int32_t number;
        uint32_t unsigned32;
        uint64_t counter64;
        ASN_OCT_T string;
        ASN_OID_T object;
    } asnValue;
} ASN_ANY_T;
typedef struct { ASN_OID_T name; ASN_ANY_T value; } SNMP_VB_T;
typedef struct { SNMP_VB_T *list; UINT len; } SNMP_VBL_T;
#pragma pack(pop)
typedef struct {
    ASN_OCT_T dstParty;
    ASN_OCT_T srcParty;
    ASN_OCT_T context;
    BYTE pduType;
    BYTE pad[3];
    int32_t reqId;
    int32_t errStatus;
    int32_t errIndex;
    SNMP_VBL_T vbl;
} SNMP_MGMT_COM_T;

static void test_snmp_cluster_query(void)
{
    HMODULE hs = LoadLibraryA("snmpapi.dll");
    if (hs) {
        typedef INT  (WINAPI *PFN_OidCpy)(ASN_OID_T *, const ASN_OID_T *);
        typedef INT  (WINAPI *PFN_OidApp)(ASN_OID_T *, const ASN_OID_T *);
        typedef void (WINAPI *PFN_OidFree)(ASN_OID_T *);
        typedef DWORD (WINAPI *PFN_Enc)(DWORD, void *, BYTE **, UINT *);
        typedef void (WINAPI *PFN_MemFree)(void *);
        PFN_OidCpy pCpy = (PFN_OidCpy)GetProcAddress(hs, "SnmpUtilOidCpy");
        PFN_OidApp pApp = (PFN_OidApp)GetProcAddress(hs, "SnmpUtilOidAppend");
        PFN_OidFree pFree = (PFN_OidFree)GetProcAddress(hs, "SnmpUtilOidFree");
        PFN_Enc pEnc = (PFN_Enc)GetProcAddress(hs, "SnmpSvcEncodeMessage");
        PFN_MemFree pMFree = (PFN_MemFree)GetProcAddress(hs, "SnmpUtilMemFree");
        if (pCpy && pApp && pFree) {
            /* > 1 MiB OID (300,000 UINTs = 1.2 MiB) */
            UINT n = 300000;
            UINT *ids = (UINT *)calloc(n, sizeof(UINT));
            if (ids) {
                ids[0] = 1; ids[1] = 3; ids[2] = 6;
                ASN_OID_T src = { n, ids }, dst = { 0, NULL };
                CHECK(pCpy(&dst, &src) == 1 && dst.idLength == n, "SnmpUtilOidCpy >1MiB");
                UINT tail[4] = { 1, 2, 3, 4 };
                ASN_OID_T add = { 4, tail };
                CHECK(pApp(&dst, &add) == 1 && dst.idLength == n + 4, "SnmpUtilOidAppend >1MiB");
                pFree(&dst);
                free(ids);
            }
        }
        if (pEnc && pMFree) {
            /* > 1024 varbinds + > 64 KiB octet string */
            UINT nv = 1100;
            SNMP_VB_T *vbs = (SNMP_VB_T *)calloc(nv, sizeof(SNMP_VB_T));
            BYTE *bigs = (BYTE *)malloc(70000);
            if (vbs && bigs) {
                memset(bigs, 'A', 70000);
                static UINT oid0[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
                for (UINT i = 0; i < nv; i++) {
                    vbs[i].name.idLength = 9;
                    vbs[i].name.ids = oid0;
                    if (i == 0) {
                        vbs[i].value.asnType = 0x04; /* ASN_OCTETSTRING */
                        vbs[i].value.asnValue.string.stream = bigs;
                        vbs[i].value.asnValue.string.length = 70000;
                    } else {
                        vbs[i].value.asnType = 0x02; /* ASN_INTEGER */
                        vbs[i].value.asnValue.number = (int32_t)i;
                    }
                }
                SNMP_MGMT_COM_T msg;
                memset(&msg, 0, sizeof(msg));
                msg.context.stream = (BYTE *)"public";
                msg.context.length = 6;
                msg.pduType = 0xA0;
                msg.reqId = 1;
                msg.vbl.list = vbs;
                msg.vbl.len = nv;
                BYTE *buf = NULL; UINT len = 0;
                DWORD er = pEnc(1, &msg, &buf, &len);
                CHECK(er == 0 && buf != NULL && len > 70000, "SnmpSvcEncodeMessage 1100 vbs + 70KB str er=%lu len=%u",
                      (unsigned long)er, len);
                if (buf) pMFree(buf);
            }
            free(vbs);
            free(bigs);
        }
    }

    HMODULE hm = LoadLibraryA("mgmtapi.dll");
    if (hm) {
        typedef BOOL (WINAPI *PFN_OidToStr)(const ASN_OID_T *, char **);
        typedef void (WINAPI *PFN_MemFree)(void *);
        PFN_OidToStr pStr = (PFN_OidToStr)GetProcAddress(hm, "SnmpMgrOidToStr");
        PFN_MemFree pMFree = hs ? (PFN_MemFree)GetProcAddress(hs, "SnmpUtilMemFree") : NULL;
        if (pStr && pMFree) {
            UINT n = 300000;
            UINT *ids = (UINT *)calloc(n, sizeof(UINT));
            if (ids) {
                ids[0] = 1; ids[1] = 3;
                ASN_OID_T oid = { n, ids };
                char *out = NULL;
                CHECK(pStr(&oid, &out) && out != NULL, "SnmpMgrOidToStr >1MiB");
                if (out) pMFree(out);
                free(ids);
            }
        }
    }

    HMODULE hcl = LoadLibraryA("clusapi.dll");
    if (hcl) {
        typedef DWORD (WINAPI *PFN_SetPri)(HANDLE, DWORD, const HANDLE *);
        typedef DWORD (WINAPI *PFN_SetPwd)(LPCWSTR, LPCWSTR, DWORD, void *, DWORD *);
        PFN_SetPri pNet = (PFN_SetPri)GetProcAddress(hcl, "SetClusterNetworkPriorityOrder");
        PFN_SetPri pGrp = (PFN_SetPri)GetProcAddress(hcl, "SetClusterGroupNodeList");
        PFN_SetPwd pPwd = (PFN_SetPwd)GetProcAddress(hcl, "SetClusterServiceAccountPassword");
        HANDLE arr[1100];
        memset(arr, 0, sizeof(arr));
        if (pNet) {
            DWORD r = pNet((HANDLE)(uintptr_t)0x1234, 1100, arr);
            CHECK(r == ERROR_INVALID_HANDLE, "SetClusterNetworkPriorityOrder(1100) rc=%lu", (unsigned long)r);
        }
        if (pGrp) {
            DWORD r = pGrp((HANDLE)(uintptr_t)0x1234, 1100, arr);
            CHECK(r == ERROR_INVALID_HANDLE, "SetClusterGroupNodeList(1100) rc=%lu", (unsigned long)r);
        }
        if (pPwd) {
            DWORD cb = 0;
            DWORD r = pPwd(L"local", L"ClusPass!H25", 0, NULL, &cb);
            CHECK(r == ERROR_SERVICE_NOT_ACTIVE, "SetClusterServiceAccountPassword rc=%lu", (unsigned long)r);
        }
    }

    HMODULE hq = LoadLibraryA("query.dll");
    if (hq) {
        typedef HRESULT (WINAPI *PFN_Make)(void **, ULONG, const DWORD *, const WCHAR *const *, const WCHAR *const *, const WCHAR *const *);
        PFN_Make pMake = (PFN_Make)GetProcAddress(hq, "CIMakeICommand");
        if (pMake) {
            enum { N = 1100 };
            DWORD *depths = (DWORD *)calloc(N, sizeof(DWORD));
            const WCHAR **ptrs = (const WCHAR **)calloc(N, sizeof(WCHAR *));
            void *cmd = (void *)(uintptr_t)1;
            HRESULT hr = pMake(&cmd, N, depths, ptrs, ptrs, ptrs);
            CHECK(hr == (HRESULT)0x80070426u && cmd == NULL, "CIMakeICommand(1100) hr=0x%lx", (unsigned long)hr);
            free(depths);
            free(ptrs);
        }
    }
}

/* ================================================================== 10. P2 dhcpcsvc, winscard, winbio, aclapi, crypto */
typedef struct {
    ULONG Flags;
    ULONG OptionId;
    BOOL IsVendor;
    BYTE *Data;
    DWORD nBytesData;
} DHCPCAPI_PARAMS_T;
typedef struct {
    ULONG nParams;
    DHCPCAPI_PARAMS_T *Params;
} DHCPCAPI_PARAMS_ARRAY_T;

static void test_misc_caps_and_hkdf(void)
{
    /* dhcpcsvc: >1024 params */
    HMODULE hd = LoadLibraryA("dhcpcsvc.dll");
    if (hd) {
        typedef DWORD (WINAPI *PFN_Reg)(DWORD, void *, LPWSTR, void *, DHCPCAPI_PARAMS_ARRAY_T, void *);
        typedef DWORD (WINAPI *PFN_Unreg)(DWORD, void *, void *);
        PFN_Reg pReg = (PFN_Reg)GetProcAddress(hd, "DhcpRegisterParamChange");
        PFN_Unreg pUnreg = (PFN_Unreg)GetProcAddress(hd, "DhcpDeRegisterParamChange");
        if (pReg && pUnreg) {
            DHCPCAPI_PARAMS_T *ps = (DHCPCAPI_PARAMS_T *)calloc(1100, sizeof(DHCPCAPI_PARAMS_T));
            if (ps) {
                DHCPCAPI_PARAMS_ARRAY_T arr = { 1100, ps };
                HANDLE ev = NULL;
                DWORD r = pReg(0x0001 /* DHCPCAPI_REGISTER_HANDLE_EVENT */, NULL, NULL, NULL, arr, &ev);
                CHECK(r == ERROR_SUCCESS && ev != NULL, "DhcpRegisterParamChange(1100) rc=%lu", (unsigned long)r);
                if (ev) pUnreg(0, NULL, ev);
                free(ps);
            }
        }
    }

    /* winscard: >1024 multi-string entries */
    HMODULE hsc = LoadLibraryA("winscard.dll");
    if (hsc) {
        typedef LONG (WINAPI *PFN_Est)(DWORD, const void *, const void *, ULONG_PTR *);
        typedef LONG (WINAPI *PFN_Rel)(ULONG_PTR);
        typedef LONG (WINAPI *PFN_ListR)(ULONG_PTR, LPCWSTR, LPWSTR, DWORD *);
        PFN_Est pEst = (PFN_Est)GetProcAddress(hsc, "SCardEstablishContext");
        PFN_Rel pRel = (PFN_Rel)GetProcAddress(hsc, "SCardReleaseContext");
        PFN_ListR pList = (PFN_ListR)GetProcAddress(hsc, "SCardListReadersW");
        if (pEst && pRel && pList) {
            ULONG_PTR ctx = 0;
            if (pEst(0, NULL, NULL, &ctx) == 0 && ctx) {
                /* Build a multi-SZ with 1100 short group names */
                size_t cap = 1100 * 4 + 2;
                WCHAR *ms = (WCHAR *)calloc(cap, sizeof(WCHAR));
                if (ms) {
                    WCHAR *p = ms;
                    for (int i = 0; i < 1100; i++) {
                        p[0] = L'G'; p[1] = L'1'; p[2] = 0;
                        p += 3;
                    }
                    *p = 0;
                    DWORD cch = 0;
                    LONG r = pList(ctx, ms, NULL, &cch);
                    CHECK(r != (LONG)0x80100004u /* SCARD_E_INVALID_PARAMETER */,
                          "SCardListReadersW(1100 groups) rc=0x%lx", (unsigned long)r);
                    free(ms);
                }
                pRel(ctx);
            }
        }
    }

    /* winbio: >65536 credential cap removed */
    HMODULE hwb = LoadLibraryA("winbio.dll");
    if (hwb) {
        typedef HRESULT (WINAPI *PFN_SetCred)(ULONG, BYTE *, SIZE_T, ULONG);
        PFN_SetCred pSet = (PFN_SetCred)GetProcAddress(hwb, "WinBioSetCredential");
        if (pSet) {
            BYTE *cred = (BYTE *)malloc(70000);
            if (cred) {
                memset(cred, 0x5A, 70000);
                HRESULT hr = pSet(1, cred, 70000, 1);
                CHECK(hr == S_OK, "WinBioSetCredential(70000) hr=0x%lx", (unsigned long)hr);
                free(cred);
            }
        }
    }

    /* security_aclapi: SetEntriesInAclW >65536 NOT_USED_ACCESS entries accepted */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef struct {
            void *pMultipleTrustee;
            DWORD MultipleTrusteeOperation;
            DWORD TrusteeForm;
            DWORD TrusteeType;
            WCHAR *ptstrName;
        } TRUSTEE_W_T;
        typedef struct {
            DWORD grfAccessPermissions;
            DWORD grfAccessMode;
            DWORD grfInheritance;
            TRUSTEE_W_T Trustee;
        } EXPLICIT_ACCESS_W_T;
        typedef DWORD (WINAPI *PFN_SetEntriesW)(ULONG, EXPLICIT_ACCESS_W_T *, PACL, PACL *);
        PFN_SetEntriesW pSet = (PFN_SetEntriesW)GetProcAddress(hadv, "SetEntriesInAclW");
        if (pSet) {
            ULONG n = 66000;
            EXPLICIT_ACCESS_W_T *ea = (EXPLICIT_ACCESS_W_T *)calloc(n, sizeof(EXPLICIT_ACCESS_W_T));
            if (ea) {
                /* grfAccessMode == 0 (NOT_USED_ACCESS) exercises >65536 cap removal without overflowing 16-bit ACL size */
                PACL out = NULL;
                DWORD r = pSet(n, ea, NULL, &out);
                CHECK(r == ERROR_SUCCESS && out != NULL, "SetEntriesInAclW(66000) rc=%lu", (unsigned long)r);
                if (out) LocalFree(out);
                free(ea);
            }
        }
    }

    /* crypto.cpp: TLS 1.3 SslExtractEarlyKey + SslExpandPreSharedKey (255-byte nonce) */
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    if (hnc) {
        typedef LONG (WINAPI *PFN_OpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *PFN_FreeObj)(ULONG_PTR, DWORD);
        typedef LONG (WINAPI *PFN_Early)(ULONG_PTR, ULONG_PTR, LPCWSTR, ULONG_PTR, const BYTE *, ULONG_PTR *, DWORD);
        typedef LONG (WINAPI *PFN_Psk)(ULONG_PTR, ULONG_PTR, LPCWSTR, const BYTE *, DWORD, ULONG_PTR *, DWORD);
        PFN_OpenProv pOpen = (PFN_OpenProv)GetProcAddress(hnc, "SslOpenProvider");
        PFN_FreeObj pFree = (PFN_FreeObj)GetProcAddress(hnc, "SslFreeObject");
        PFN_Early pEarly = (PFN_Early)GetProcAddress(hnc, "SslExtractEarlyKey");
        PFN_Psk pPsk = (PFN_Psk)GetProcAddress(hnc, "SslExpandPreSharedKey");
        if (pOpen && pFree && pEarly && pPsk) {
            ULONG_PTR prov = 0, ek = 0, psk = 0;
            LONG r = pOpen(&prov, L"Microsoft SSL Protocol Provider", 0);
            CHECK(r == 0 && prov != 0, "SslOpenProvider rc=0x%lx", (unsigned long)r);
            if (r == 0 && prov) {
                r = pEarly(prov, 0, L"SHA256", 0, NULL, &ek, 0);
                CHECK(r == 0 && ek != 0, "SslExtractEarlyKey rc=0x%lx", (unsigned long)r);
                if (r == 0 && ek) {
                    BYTE nonce[255];
                    memset(nonce, 0x33, sizeof(nonce));
                    r = pPsk(prov, ek, L"SHA256", nonce, 255, &psk, 0);
                    CHECK(r == 0 && psk != 0, "SslExpandPreSharedKey(255) rc=0x%lx", (unsigned long)r);
                    if (psk) pFree(psk, 0);
                    pFree(ek, 0);
                }
                pFree(prov, 0);
            }
        }
    }
}

int main(void)
{
    init_probe_pages();
    test_ncrypt_unwind();
    test_iphlpapi();
    test_rpcrt4();
    test_wlanapi();
    test_wldap32_and_httpapi();
    test_activeds_and_sip();
    test_snmp_cluster_query();
    test_misc_caps_and_hkdf();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_unmapped) VirtualFree(g_unmapped, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H25_NET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H25_NET_1440 OK\n");
    return 0;
}
