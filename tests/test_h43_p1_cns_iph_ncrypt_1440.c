/*
 * Regression tests for Hunt 43 P1/P2 (H43-CNS-03/04/05/08/09/11/12):
 *   - iphlpapi: PfGetInterfaceStatistics *bufsz TOCTOU, ParseNetworkString / GetIpAddrTable /
 *               NhpAllocateAndGetInterfaceInfoFromStack RW->RO non-clobber, KeepErrno.
 *   - ncrypt (DPAPI-NG): NCryptProtectKey / NCryptUnprotectKey (pcb_res=RW, pb_out=RO) non-clobber,
 *               Protect/UnprotectSecret & Stream round-trip, RO out-handle rollback, KeepErrno
 *               (incl. PCP stat("/dev/tpmrm0")).
 *   - ole32_storage: IStream::Read/Write/CopyTo RW->RO non-clobber (incl. 1-byte-RW -> RO page),
 *               Seek/Stat/Clone validation, KeepErrno across StgCreateDocfile/StgIsStorageFile/StgSetTimes.
 *   - msisip & crypt_sip: MsiSIP* round-trip + RO output non-clobber + CryptSIPRetrieveSubjectGuid
 *               + CryptSIPGetSealedDigest + KeepErrno.
 */
#define _CRT_SECURE_NO_WARNINGS
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

/* Two adjacent pages: page 0 = PAGE_READWRITE, page 1 = PAGE_READONLY. */
static BYTE *alloc_rw_ro_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_READONLY, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ==================== 1. iphlpapi (H43-CNS-05, 11, 12) ==================== */

typedef struct {
    DWORD Format;
    union {
        struct { WCHAR Address[256]; WCHAR Port[6]; } Named;
        SOCKADDR_IN v4;
        SOCKADDR_IN6 v6;
    } u;
} NET_ADDR_INFO_;

typedef DWORD (WINAPI *fn_PfGetInterfaceStatistics)(HANDLE, void *, DWORD *, BOOL);
typedef DWORD (WINAPI *fn_ParseNetworkString)(const WCHAR *, DWORD, NET_ADDR_INFO_ *, USHORT *, BYTE *);
typedef DWORD (WINAPI *fn_GetIpAddrTable)(void *, ULONG *, BOOL);
typedef DWORD (WINAPI *fn_GetIpForwardTable)(void *, ULONG *, BOOL);
typedef DWORD (WINAPI *fn_GetAdaptersInfo)(void *, ULONG *);
typedef DWORD (WINAPI *fn_GetInterfaceInfo)(void *, ULONG *);
typedef DWORD (WINAPI *fn_GetUdpStatisticsEx2)(void *, ULONG);
typedef DWORD (WINAPI *fn_NhpAllocIfInfo)(void **, DWORD *, BOOL, HANDLE, DWORD);
typedef DWORD (WINAPI *fn_if_nametoindex)(const char *);

static volatile LONG g_pf_race_stop = 0;
static volatile DWORD *g_pf_race_sz = NULL;

static DWORD WINAPI pf_size_racer(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_pf_race_stop, 0, 0)) {
        *g_pf_race_sz = 64u;
        *g_pf_race_sz = 0x7FFFFFFFu;
    }
    return 0;
}

static void test_iphlpapi(void)
{
    HMODULE hIph = LoadLibraryA("iphlpapi.dll");
    CHECK(hIph != NULL, "LoadLibrary(iphlpapi.dll) failed");
    if (!hIph) return;

    BYTE *pair = alloc_rw_ro_pair();
    CHECK(pair != NULL, "alloc_rw_ro_pair failed");
    if (!pair) return;
    BYTE *rw_page = pair;
    BYTE *ro_page = pair + 4096;

    /* 1a. PfGetInterfaceStatistics *bufsz triple-read TOCTOU */
    fn_PfGetInterfaceStatistics pPfStats =
        (fn_PfGetInterfaceStatistics)GetProcAddress(hIph, "PfGetInterfaceStatistics");
    if (!pPfStats)
        pPfStats = (fn_PfGetInterfaceStatistics)GetProcAddress(hIph, "_PfGetInterfaceStatistics@16");
    CHECK(pPfStats != NULL, "PfGetInterfaceStatistics not found");
    if (pPfStats) {
        memset(rw_page, 0xAA, 128);
        DWORD sz = 64;
        DWORD rc = pPfStats((HANDLE)(uintptr_t)1, rw_page, &sz, FALSE);
        CHECK(rc == 0, "PfGetInterfaceStatistics valid rc=%lu", (unsigned long)rc);
        CHECK(rw_page[0] == 0 && rw_page[63] == 0 && rw_page[64] == 0xAA,
              "PfGetInterfaceStatistics zeroing mismatch");

        sz = 64;
        rc = pPfStats((HANDLE)(uintptr_t)1, ro_page, &sz, FALSE);
        CHECK(rc == ERROR_INVALID_PARAMETER, "PfGetInterfaceStatistics RO stats rc=%lu", (unsigned long)rc);

        /* Racing *bufsz between 64 and 0x7FFFFFFF must never crash or corrupt past 64 bytes */
        DWORD race_sz = 64;
        g_pf_race_sz = &race_sz;
        InterlockedExchange(&g_pf_race_stop, 0);
        HANDLE th = CreateThread(NULL, 0, pf_size_racer, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        for (int i = 0; i < 1500; i++) {
            rw_page[64] = 0x5A;
            DWORD r2 = pPfStats((HANDLE)(uintptr_t)1, rw_page, &race_sz, FALSE);
            if (r2 != 0 && r2 != ERROR_INVALID_PARAMETER) {
                CHECK(0, "PfGetInterfaceStatistics race unexpected rc=%lu", (unsigned long)r2);
                break;
            }
            if (rw_page[64] != 0x5A) {
                CHECK(0, "PfGetInterfaceStatistics race smashed byte 64");
                break;
            }
        }
        InterlockedExchange(&g_pf_race_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    /* 1b. ParseNetworkString multi-output RW->RO non-clobber */
    fn_ParseNetworkString pParseNet =
        (fn_ParseNetworkString)GetProcAddress(hIph, "ParseNetworkString");
    CHECK(pParseNet != NULL, "ParseNetworkString not found");
    if (pParseNet) {
        NET_ADDR_INFO_ info;
        memset(&info, 0x5A, sizeof(info));
        USHORT port = 0xBEEF;
        DWORD rc = pParseNet(L"127.0.0.1:8080", 0xFFFF, &info, (USHORT *)ro_page, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "ParseNetworkString (info=RW, port=RO) rc=%lu", (unsigned long)rc);
        CHECK(info.Format == 0x5A5A5A5Au, "ParseNetworkString clobbered info.Format=0x%08lx", (unsigned long)info.Format);

        memset(&info, 0x5A, sizeof(info));
        rc = pParseNet(L"127.0.0.1/8", 0xFFFF, &info, &port, (BYTE *)ro_page);
        CHECK(rc == ERROR_INVALID_PARAMETER, "ParseNetworkString (info=RW, prefix=RO) rc=%lu", (unsigned long)rc);
        CHECK(info.Format == 0x5A5A5A5Au && port == 0xBEEF,
              "ParseNetworkString clobbered info/port on RO prefix");
    }

    /* 1c. GetIpAddrTable multi-page RW->RO boundary non-clobber */
    fn_GetIpAddrTable pGetIpAddrTable =
        (fn_GetIpAddrTable)GetProcAddress(hIph, "GetIpAddrTable");
    CHECK(pGetIpAddrTable != NULL, "GetIpAddrTable not found");
    if (pGetIpAddrTable) {
        ULONG need = 0;
        DWORD rc = pGetIpAddrTable(NULL, &need, FALSE);
        CHECK(rc == ERROR_INSUFFICIENT_BUFFER && need > 4, "GetIpAddrTable size query rc=%lu need=%lu",
              (unsigned long)rc, (unsigned long)need);
        /* Place 4-byte dwNumEntries at end of RW page so rows land on RO page */
        BYTE *straddle = ro_page - 4;
        *(DWORD *)straddle = 0xCAFEBABEu;
        ULONG cap = need;
        rc = pGetIpAddrTable(straddle, &cap, FALSE);
        CHECK(rc == ERROR_INVALID_PARAMETER, "GetIpAddrTable straddle RW->RO rc=%lu", (unsigned long)rc);
        CHECK(*(DWORD *)straddle == 0xCAFEBABEu, "GetIpAddrTable clobbered dwNumEntries=0x%08lx",
              (unsigned long)*(DWORD *)straddle);
    }

    /* 1d. NhpAllocateAndGetInterfaceInfoFromStack (ppTable=RW, pdwCount=RO) non-clobber */
    fn_NhpAllocIfInfo pNhp =
        (fn_NhpAllocIfInfo)GetProcAddress(hIph, "NhpAllocateAndGetInterfaceInfoFromStack");
    CHECK(pNhp != NULL, "NhpAllocateAndGetInterfaceInfoFromStack not found");
    if (pNhp) {
        void *tbl = (void *)(uintptr_t)0x12345678u;
        DWORD rc = pNhp(&tbl, (DWORD *)ro_page, FALSE, GetProcessHeap(), 0);
        CHECK(rc == ERROR_INVALID_PARAMETER, "NhpAllocIfInfo RO count rc=%lu", (unsigned long)rc);
        CHECK(tbl == (void *)(uintptr_t)0x12345678u, "NhpAllocIfInfo clobbered ppTable=%p", tbl);
    }

    /* 1d-2. GetCurrentThreadCompartmentScope (scope=RW, id=RO) non-clobber */
    {
        typedef DWORD (WINAPI *fn_GetThrCompScope)(DWORD *, DWORD *);
        fn_GetThrCompScope pGetScope =
            (fn_GetThrCompScope)GetProcAddress(hIph, "GetCurrentThreadCompartmentScope");
        if (pGetScope) {
            DWORD sc = 0xDEADBEEFu;
            DWORD rc = pGetScope(&sc, (DWORD *)ro_page);
            CHECK(rc == ERROR_INVALID_PARAMETER && sc == 0xDEADBEEFu,
                  "GetCurrentThreadCompartmentScope (scope=RW, id=RO) rc=%lu sc=0x%08lx",
                  (unsigned long)rc, (unsigned long)sc);
        }
    }

    /* 1e. KeepErrno across iphlpapi exports */
    fn_GetAdaptersInfo pGetAdaptersInfo = (fn_GetAdaptersInfo)GetProcAddress(hIph, "GetAdaptersInfo");
    fn_GetInterfaceInfo pGetInterfaceInfo = (fn_GetInterfaceInfo)GetProcAddress(hIph, "GetInterfaceInfo");
    fn_GetUdpStatisticsEx2 pGetUdpStats2 = (fn_GetUdpStatisticsEx2)GetProcAddress(hIph, "GetUdpStatisticsEx2");
    fn_if_nametoindex pIfNameToIdx = (fn_if_nametoindex)GetProcAddress(hIph, "if_nametoindex");
    fn_GetIpForwardTable pGetFwd = (fn_GetIpForwardTable)GetProcAddress(hIph, "GetIpForwardTable");

    errno = EILSEQ;
    if (pGetAdaptersInfo) { ULONG s = 0; pGetAdaptersInfo(NULL, &s); CHECK(errno == EILSEQ, "GetAdaptersInfo clobbered errno=%d", errno); }
    if (pGetInterfaceInfo) { ULONG s = 0; pGetInterfaceInfo(NULL, &s); CHECK(errno == EILSEQ, "GetInterfaceInfo clobbered errno=%d", errno); }
    if (pGetFwd) { ULONG s = 0; pGetFwd(NULL, &s, FALSE); CHECK(errno == EILSEQ, "GetIpForwardTable clobbered errno=%d", errno); }
    if (pGetUdpStats2) { BYTE st[64]; pGetUdpStats2(st, AF_INET); CHECK(errno == EILSEQ, "GetUdpStatisticsEx2 clobbered errno=%d", errno); }
    if (pIfNameToIdx) { (void)pIfNameToIdx("titania_nonexistent_if_999"); CHECK(errno == EILSEQ, "if_nametoindex clobbered errno=%d", errno); }

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ==================== 2. ncrypt DPAPI-NG (H43-CNS-04, 03, 12) ==================== */

typedef LONG (WINAPI *fn_NCryptOpenKeyProtector)(const WCHAR *, DWORD, void **);
typedef LONG (WINAPI *fn_NCryptCloseKeyProtector)(void *);
typedef LONG (WINAPI *fn_NCryptDuplicateKeyProtectorHandle)(void *, void **, DWORD);
typedef LONG (WINAPI *fn_NCryptProtectKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *, void *);
typedef LONG (WINAPI *fn_NCryptUnprotectKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NCryptCreateProtectionDescriptor)(const WCHAR *, DWORD, void **);
typedef LONG (WINAPI *fn_NCryptCloseProtectionDescriptor)(void *);
typedef LONG (WINAPI *fn_NCryptProtectSecret)(void *, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *);
typedef LONG (WINAPI *fn_NCryptUnprotectSecret)(void **, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *);
typedef LONG (WINAPI *fn_NCryptOpenStorageProvider)(ULONG_PTR *, const WCHAR *, DWORD);
typedef LONG (WINAPI *fn_NCryptCreatePersistedKey)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
typedef LONG (WINAPI *fn_NCryptFreeObject)(ULONG_PTR);

static void test_ncrypt_dpapi_ng(void)
{
    HMODULE hNc = LoadLibraryA("ncrypt.dll");
    CHECK(hNc != NULL, "LoadLibrary(ncrypt.dll) failed");
    if (!hNc) return;

    BYTE *pair = alloc_rw_ro_pair();
    CHECK(pair != NULL, "alloc_rw_ro_pair failed");
    if (!pair) return;
    BYTE *ro_page = pair + 4096;

    fn_NCryptOpenKeyProtector pOpenKp = (fn_NCryptOpenKeyProtector)GetProcAddress(hNc, "NCryptOpenKeyProtector");
    fn_NCryptCloseKeyProtector pCloseKp = (fn_NCryptCloseKeyProtector)GetProcAddress(hNc, "NCryptCloseKeyProtector");
    fn_NCryptDuplicateKeyProtectorHandle pDupKp = (fn_NCryptDuplicateKeyProtectorHandle)GetProcAddress(hNc, "NCryptDuplicateKeyProtectorHandle");
    fn_NCryptProtectKey pProtKey = (fn_NCryptProtectKey)GetProcAddress(hNc, "NCryptProtectKey");
    fn_NCryptUnprotectKey pUnprotKey = (fn_NCryptUnprotectKey)GetProcAddress(hNc, "NCryptUnprotectKey");
    fn_NCryptCreateProtectionDescriptor pCreateDesc = (fn_NCryptCreateProtectionDescriptor)GetProcAddress(hNc, "NCryptCreateProtectionDescriptor");
    fn_NCryptCloseProtectionDescriptor pCloseDesc = (fn_NCryptCloseProtectionDescriptor)GetProcAddress(hNc, "NCryptCloseProtectionDescriptor");
    fn_NCryptProtectSecret pProtSec = (fn_NCryptProtectSecret)GetProcAddress(hNc, "NCryptProtectSecret");
    fn_NCryptUnprotectSecret pUnprotSec = (fn_NCryptUnprotectSecret)GetProcAddress(hNc, "NCryptUnprotectSecret");

    CHECK(pOpenKp && pCloseKp && pDupKp && pProtKey && pUnprotKey && pCreateDesc && pCloseDesc && pProtSec && pUnprotSec,
          "missing DPAPI-NG exports");
    if (pOpenKp && pCloseKp && pDupKp && pProtKey && pUnprotKey && pCreateDesc && pCloseDesc && pProtSec && pUnprotSec) {
        /* RO ph_* rejects cleanly without leaking */
        CHECK(pOpenKp(L"LOCAL=user", 0, (void **)ro_page) == (LONG)0x80090027,
              "NCryptOpenKeyProtector RO ph_kp should fail");
        CHECK(pCreateDesc(L"LOCAL=user", 0, (void **)ro_page) == (LONG)0x80090027,
              "NCryptCreateProtectionDescriptor RO ph_desc should fail");

        void *kp = NULL, *kp2 = NULL;
        errno = EILSEQ;
        LONG st = pOpenKp(L"LOCAL=user", 0, &kp);
        CHECK(st == 0 && kp != NULL && errno == EILSEQ, "NCryptOpenKeyProtector st=0x%lx errno=%d", (unsigned long)st, errno);

        CHECK(pDupKp(kp, (void **)ro_page, 0) == (LONG)0x80090027, "NCryptDuplicateKeyProtectorHandle RO");
        st = pDupKp(kp, &kp2, 0);
        CHECK(st == 0 && kp2 != NULL, "NCryptDuplicateKeyProtectorHandle st=0x%lx", (unsigned long)st);

        static const BYTE secret[32] = "TitaniaH43DpapiNgSecretKey12345";
        ULONG need = 0;
        errno = EILSEQ;
        st = pProtKey(kp, secret, sizeof(secret), 0, NULL, 0, &need, NULL);
        CHECK(st == 0 && need > sizeof(secret) && errno == EILSEQ,
              "NCryptProtectKey size query st=0x%lx need=%lu errno=%d", (unsigned long)st, (unsigned long)need, errno);

        /* H43-CNS-04: (pcb_res=RW, pb_out=RO) MUST NOT clobber *pcb_res */
        ULONG sentinel = 0xDEADBEEFu;
        st = pProtKey(kp, secret, sizeof(secret), 0, ro_page, 4096, &sentinel, NULL);
        CHECK(st == (LONG)0x80090027, "NCryptProtectKey RO pb_out st=0x%lx", (unsigned long)st);
        CHECK(sentinel == 0xDEADBEEFu, "NCryptProtectKey clobbered *pcb_res=0x%08lx", (unsigned long)sentinel);

        BYTE sealed[512];
        ULONG sealed_len = 0;
        st = pProtKey(kp, secret, sizeof(secret), 0, sealed, sizeof(sealed), &sealed_len, NULL);
        CHECK(st == 0 && sealed_len == need, "NCryptProtectKey fill st=0x%lx", (unsigned long)st);

        /* H43-CNS-04: NCryptUnprotectKey (pcb_res=RW, pb_out=RO) MUST NOT clobber *pcb_res */
        sentinel = 0xDEADBEEFu;
        st = pUnprotKey(kp2, sealed, sealed_len, 0, ro_page, 4096, &sentinel);
        CHECK(st == (LONG)0x80090027, "NCryptUnprotectKey RO pb_out st=0x%lx", (unsigned long)st);
        CHECK(sentinel == 0xDEADBEEFu, "NCryptUnprotectKey clobbered *pcb_res=0x%08lx", (unsigned long)sentinel);

        BYTE plain[64];
        ULONG plain_len = 0;
        errno = EILSEQ;
        st = pUnprotKey(kp2, sealed, sealed_len, 0, plain, sizeof(plain), &plain_len);
        CHECK(st == 0 && plain_len == sizeof(secret) && memcmp(plain, secret, sizeof(secret)) == 0 && errno == EILSEQ,
              "NCryptUnprotectKey round-trip st=0x%lx len=%lu errno=%d", (unsigned long)st, (unsigned long)plain_len, errno);

        pCloseKp(kp2);
        pCloseKp(kp);

        /* NCryptProtectSecret / NCryptUnprotectSecret round-trip + RO ph_desc */
        void *desc = NULL;
        st = pCreateDesc(L"LOCAL=user", 0, &desc);
        CHECK(st == 0 && desc != NULL, "NCryptCreateProtectionDescriptor st=0x%lx", (unsigned long)st);
        BYTE *blob = NULL;
        ULONG cb_blob = 0;
        errno = EILSEQ;
        st = pProtSec(desc, 0, secret, sizeof(secret), NULL, NULL, &blob, &cb_blob);
        CHECK(st == 0 && blob != NULL && cb_blob > 0 && errno == EILSEQ,
              "NCryptProtectSecret st=0x%lx errno=%d", (unsigned long)st, errno);
        if (blob) {
            /* NO_DECRYPT with RO ph_desc */
            st = pUnprotSec((void **)ro_page, 1u /* NCRYPT_UNPROTECT_NO_DECRYPT */, blob, cb_blob, NULL, NULL, NULL, NULL);
            CHECK(st == (LONG)0x80090027, "NCryptUnprotectSecret NO_DECRYPT RO ph_desc st=0x%lx", (unsigned long)st);

            BYTE *out_plain = NULL;
            ULONG out_cb = 0;
            void *out_desc = NULL;
            errno = EILSEQ;
            st = pUnprotSec(&out_desc, 0, blob, cb_blob, NULL, NULL, &out_plain, &out_cb);
            CHECK(st == 0 && out_plain != NULL && out_cb == sizeof(secret) &&
                  memcmp(out_plain, secret, sizeof(secret)) == 0 && out_desc != NULL && errno == EILSEQ,
                  "NCryptUnprotectSecret round-trip st=0x%lx errno=%d", (unsigned long)st, errno);
            if (out_plain) LocalFree(out_plain);
            if (out_desc) pCloseDesc(out_desc);
            LocalFree(blob);
        }
        if (desc) pCloseDesc(desc);
    }

    /* H43-CNS-12: PCP stat("/dev/tpmrm0") must preserve errno */
    fn_NCryptOpenStorageProvider pOpenProv = (fn_NCryptOpenStorageProvider)GetProcAddress(hNc, "NCryptOpenStorageProvider");
    fn_NCryptCreatePersistedKey pCreateKey = (fn_NCryptCreatePersistedKey)GetProcAddress(hNc, "NCryptCreatePersistedKey");
    fn_NCryptFreeObject pFreeObj = (fn_NCryptFreeObject)GetProcAddress(hNc, "NCryptFreeObject");
    if (pOpenProv && pCreateKey && pFreeObj) {
        ULONG_PTR pcp = 0;
        errno = EILSEQ;
        if (pOpenProv(&pcp, L"Microsoft Platform Crypto Provider", 0) == 0 && pcp) {
            ULONG_PTR kh = 0;
            (void)pCreateKey(pcp, &kh, L"RSA", L"test_pcp_errno", 0, 0);
            CHECK(errno == EILSEQ, "PCP NCryptCreatePersistedKey clobbered errno=%d", errno);
            if (kh) pFreeObj(kh);
            pFreeObj(pcp);
        }
    }

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ==================== 3. ole32_storage (H43-CNS-08, 12) ==================== */

static void test_ole32_storage(void)
{
    BYTE *pair = alloc_rw_ro_pair();
    CHECK(pair != NULL, "alloc_rw_ro_pair failed");
    if (!pair) return;
    BYTE *ro_page = pair + 4096;

    errno = EILSEQ;
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL && errno == EILSEQ, "StgCreateDocfile hr=0x%08lx errno=%d", (unsigned long)hr, errno);
    if (!stg) { VirtualFree(pair, 0, MEM_RELEASE); return; }

    IStream *stm = NULL, *stm2 = NULL;
    hr = IStorage_CreateStream(stg, L"data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
    hr = IStorage_CreateStream(stg, L"dst", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm2);
    CHECK(hr == S_OK && stm2 != NULL, "CreateStream dst hr=0x%08lx", (unsigned long)hr);

    if (stm && stm2) {
        static const char payload[32] = "0123456789ABCDEF0123456789ABCDE";
        ULONG put = 0;
        errno = EILSEQ;
        hr = IStream_Write(stm, payload, sizeof(payload), &put);
        CHECK(hr == S_OK && put == sizeof(payload) && errno == EILSEQ,
              "IStream::Write hr=0x%08lx put=%lu errno=%d", (unsigned long)hr, (unsigned long)put, errno);

        /* H43-CNS-08: Write (put=RW, buf=NULL) must not clobber *put */
        ULONG sentinel = 0xCAFEBABEu;
        hr = IStream_Write(stm, NULL, 16, &sentinel);
        CHECK(hr == STG_E_INVALIDPOINTER && sentinel == 0xCAFEBABEu,
              "IStream::Write NULL buf hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel);

        LARGE_INTEGER zero = {0};
        ULARGE_INTEGER pos = {0};
        hr = IStream_Seek(stm, zero, STREAM_SEEK_SET, &pos);
        CHECK(hr == S_OK && pos.QuadPart == 0, "IStream::Seek hr=0x%08lx", (unsigned long)hr);

        /* Seek with RO newpos */
        hr = IStream_Seek(stm, zero, STREAM_SEEK_SET, (ULARGE_INTEGER *)ro_page);
        CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Seek RO newpos hr=0x%08lx", (unsigned long)hr);

        /* H43-CNS-08: Read (got=RW, buf=NULL/RO/straddle-1-byte-RW-to-RO) must NOT clobber *got */
        sentinel = 0xCAFEBABEu;
        hr = IStream_Read(stm, NULL, 16, &sentinel);
        CHECK(hr == STG_E_INVALIDPOINTER && sentinel == 0xCAFEBABEu,
              "IStream::Read NULL buf hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel);

        sentinel = 0xCAFEBABEu;
        hr = IStream_Read(stm, ro_page, 16, &sentinel);
        CHECK(hr == STG_E_INVALIDPOINTER && sentinel == 0xCAFEBABEu,
              "IStream::Read RO buf hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel);

        /* Straddle: 1 byte RW, remaining 15 bytes on RO page! */
        sentinel = 0xCAFEBABEu;
        hr = IStream_Read(stm, ro_page - 1, 16, &sentinel);
        CHECK(hr == STG_E_INVALIDPOINTER && sentinel == 0xCAFEBABEu,
              "IStream::Read straddle RW->RO hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel);

        /* H43-CNS-08: CopyTo (rd=RW, wr=RO) and (rd=RW, dst=NULL) must NOT clobber *rd */
        ULARGE_INTEGER rd_sent;
        rd_sent.QuadPart = 0x1122334455667788ULL;
        ULARGE_INTEGER cb_copy; cb_copy.QuadPart = 16;
        hr = IStream_CopyTo(stm, stm2, cb_copy, &rd_sent, (ULARGE_INTEGER *)ro_page);
        CHECK(hr == STG_E_INVALIDPOINTER && rd_sent.QuadPart == 0x1122334455667788ULL,
              "IStream::CopyTo (rd=RW, wr=RO) hr=0x%08lx rd=0x%llx", (unsigned long)hr, (unsigned long long)rd_sent.QuadPart);

        rd_sent.QuadPart = 0x1122334455667788ULL;
        hr = IStream_CopyTo(stm, NULL, cb_copy, &rd_sent, NULL);
        CHECK(hr == STG_E_INVALIDPOINTER && rd_sent.QuadPart == 0x1122334455667788ULL,
              "IStream::CopyTo (rd=RW, dst=NULL) hr=0x%08lx rd=0x%llx", (unsigned long)hr, (unsigned long long)rd_sent.QuadPart);

        /* Valid read back & CopyTo */
        char back[32] = {0};
        ULONG got = 0;
        errno = EILSEQ;
        hr = IStream_Read(stm, back, sizeof(back), &got);
        CHECK(hr == S_OK && got == sizeof(payload) && memcmp(back, payload, sizeof(payload)) == 0 && errno == EILSEQ,
              "IStream::Read valid hr=0x%08lx got=%lu errno=%d", (unsigned long)hr, (unsigned long)got, errno);

        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        ULARGE_INTEGER rdc = {0}, wrc = {0};
        hr = IStream_CopyTo(stm, stm2, cb_copy, &rdc, &wrc);
        CHECK(hr == S_OK && rdc.QuadPart == 16 && wrc.QuadPart == 16,
              "IStream::CopyTo valid hr=0x%08lx rd=%llu wr=%llu",
              (unsigned long)hr, (unsigned long long)rdc.QuadPart, (unsigned long long)wrc.QuadPart);
    }

    if (stm2) IStream_Release(stm2);
    if (stm) IStream_Release(stm);
    errno = EILSEQ;
    IStorage_Commit(stg, 0);
    IStorage_Release(stg);
    CHECK(errno == EILSEQ, "IStorage Commit/Release clobbered errno=%d", errno);

    /* StgIsStorageFile & StgSetTimes on nonexistent file preserve errno */
    errno = EILSEQ;
    (void)StgIsStorageFile(L"C:\\nonexistent_h43_stg_file_999.stg");
    CHECK(errno == EILSEQ, "StgIsStorageFile clobbered errno=%d", errno);
    FILETIME ft = {1, 1};
    (void)StgSetTimes(L"C:\\nonexistent_h43_stg_file_999.stg", &ft, &ft, &ft);
    CHECK(errno == EILSEQ, "StgSetTimes clobbered errno=%d", errno);

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ==================== 4. msisip & crypt_sip (H43-CNS-09, 12) ==================== */

typedef struct { DWORD cbData; BYTE *pbData; } SIP_BLOB_;
typedef struct { char *pszObjId; SIP_BLOB_ Parameters; } SIP_ALGID_;

#pragma pack(push, 8)
typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    SIP_ALGID_ DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} SIP_SUBJECTINFO_;
#pragma pack(pop)

typedef BOOL (WINAPI *fn_MsiSIPIsMyTypeOfFile)(WCHAR *, GUID *);
typedef BOOL (WINAPI *fn_MsiSIPCreateIndirectData)(SIP_SUBJECTINFO_ *, DWORD *, void *);
typedef BOOL (WINAPI *fn_MsiSIPVerifyIndirectData)(SIP_SUBJECTINFO_ *, void *);
typedef BOOL (WINAPI *fn_MsiSIPPutSignedDataMsg)(SIP_SUBJECTINFO_ *, DWORD, DWORD *, DWORD, BYTE *);
typedef BOOL (WINAPI *fn_MsiSIPGetSignedDataMsg)(SIP_SUBJECTINFO_ *, DWORD *, DWORD, DWORD *, BYTE *);
typedef BOOL (WINAPI *fn_MsiSIPRemoveSignedDataMsg)(SIP_SUBJECTINFO_ *, DWORD);
typedef BOOL (WINAPI *fn_CryptSIPRetrieveSubjectGuid)(const WCHAR *, HANDLE, GUID *);
typedef BOOL (WINAPI *fn_CryptSIPGetSealedDigest)(void *, const BYTE *, DWORD, BYTE *, DWORD *);

static const GUID kGuidMsiSip = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kClsidMsiDb = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGuidPeSip  = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static void test_msisip_and_crypt_sip(void)
{
    BYTE *pair = alloc_rw_ro_pair();
    CHECK(pair != NULL, "alloc_rw_ro_pair failed");
    if (!pair) return;
    BYTE *ro_page = pair + 4096;

    /* Create a temp MSI-CLSID CFB file */
    WCHAR tmp_dir[MAX_PATH] = {0}, msi_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"msi", 0, msi_path);

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(msi_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile(msi_path) hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        IStorage_SetClass(stg, &kClsidMsiDb);
        IStream *stm = NULL;
        if (IStorage_CreateStream(stg, L"Summary", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm) {
            static const char d[] = "hello msi sip test payload";
            ULONG w = 0;
            IStream_Write(stm, d, sizeof(d), &w);
            IStream_Release(stm);
        }
        IStorage_Commit(stg, 0);
        IStorage_Release(stg);
    }

    HMODULE hMsi = LoadLibraryA("msisip.dll");
    CHECK(hMsi != NULL, "LoadLibrary(msisip.dll) failed");
    if (hMsi) {
        fn_MsiSIPIsMyTypeOfFile pIsMy = (fn_MsiSIPIsMyTypeOfFile)GetProcAddress(hMsi, "MsiSIPIsMyTypeOfFile");
        fn_MsiSIPCreateIndirectData pCreate = (fn_MsiSIPCreateIndirectData)GetProcAddress(hMsi, "MsiSIPCreateIndirectData");
        fn_MsiSIPVerifyIndirectData pVerify = (fn_MsiSIPVerifyIndirectData)GetProcAddress(hMsi, "MsiSIPVerifyIndirectData");
        fn_MsiSIPPutSignedDataMsg pPut = (fn_MsiSIPPutSignedDataMsg)GetProcAddress(hMsi, "MsiSIPPutSignedDataMsg");
        fn_MsiSIPGetSignedDataMsg pGet = (fn_MsiSIPGetSignedDataMsg)GetProcAddress(hMsi, "MsiSIPGetSignedDataMsg");
        fn_MsiSIPRemoveSignedDataMsg pRem = (fn_MsiSIPRemoveSignedDataMsg)GetProcAddress(hMsi, "MsiSIPRemoveSignedDataMsg");
        CHECK(pIsMy && pCreate && pVerify && pPut && pGet && pRem, "missing msisip exports");

        if (pIsMy && pCreate && pVerify && pPut && pGet && pRem) {
            GUID g = {0};
            errno = EILSEQ;
            BOOL ok = pIsMy(msi_path, &g);
            CHECK(ok && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && errno == EILSEQ,
                  "MsiSIPIsMyTypeOfFile ok=%d errno=%d", (int)ok, errno);
            CHECK(!pIsMy(msi_path, (GUID *)ro_page), "MsiSIPIsMyTypeOfFile RO subject should fail");

            GUID subj_g = kGuidMsiSip;
            SIP_SUBJECTINFO_ si;
            memset(&si, 0, sizeof(si));
            si.cbSize = sizeof(si);
            si.pgSubjectType = &subj_g;
            si.pwsFileName = msi_path;
            si.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26"; /* SHA-1 supported by default PROV_RSA_FULL */

            DWORD cb_ind = 0;
            errno = EILSEQ;
            ok = pCreate(&si, &cb_ind, NULL);
            CHECK(ok && cb_ind > 0 && errno == EILSEQ,
                  "MsiSIPCreateIndirectData size ok=%d cb=%lu errno=%d", (int)ok, (unsigned long)cb_ind, errno);

            /* RO pIndirectData must fail cleanly and not clobber *pcbIndirectData */
            DWORD sent_cb = cb_ind + 64;
            ok = pCreate(&si, &sent_cb, ro_page);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && sent_cb == cb_ind + 64,
                  "MsiSIPCreateIndirectData RO out ok=%d gle=%lu cb=%lu",
                  (int)ok, (unsigned long)GetLastError(), (unsigned long)sent_cb);

            BYTE ind_buf[512];
            DWORD ind_sz = sizeof(ind_buf);
            errno = EILSEQ;
            ok = pCreate(&si, &ind_sz, ind_buf);
            CHECK(ok && ind_sz == cb_ind && errno == EILSEQ,
                  "MsiSIPCreateIndirectData fill ok=%d errno=%d", (int)ok, errno);
            ok = pVerify(&si, ind_buf);
            CHECK(ok && errno == EILSEQ, "MsiSIPVerifyIndirectData ok=%d errno=%d", (int)ok, errno);

            /* Put/Get/Remove SignedDataMsg (valid DER SEQUENCE: 30 06 01 02 03 04 05 06) */
            BYTE fake_sig[8] = { 0x30, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
            DWORD idx = 99;
            errno = EILSEQ;
            ok = pPut(&si, 0x00010001u, &idx, sizeof(fake_sig), fake_sig);
            CHECK(ok && idx == 0 && errno == EILSEQ, "MsiSIPPutSignedDataMsg ok=%d idx=%lu errno=%d", (int)ok, (unsigned long)idx, errno);

            /* Size query with (pcb=RW, pdwEncodingType=RO) must NOT clobber *pcb */
            DWORD cb_sent = 0xABCDEF01u;
            ok = pGet(&si, (DWORD *)ro_page, 0, &cb_sent, NULL);
            CHECK(!ok && cb_sent == 0xABCDEF01u, "MsiSIPGetSignedDataMsg RO enc ok=%d cb=0x%08lx",
                  (int)ok, (unsigned long)cb_sent);

            DWORD enc = 0, sig_cb = 0;
            ok = pGet(&si, &enc, 0, &sig_cb, NULL);
            CHECK(ok && sig_cb == sizeof(fake_sig) && enc == 0x00010001u && errno == EILSEQ,
                  "MsiSIPGetSignedDataMsg size ok=%d cb=%lu enc=0x%lx errno=%d",
                  (int)ok, (unsigned long)sig_cb, (unsigned long)enc, errno);

            BYTE got_sig[16] = {0};
            sig_cb = sizeof(got_sig);
            ok = pGet(&si, &enc, 0, &sig_cb, got_sig);
            CHECK(ok && sig_cb == sizeof(fake_sig) && memcmp(got_sig, fake_sig, sizeof(fake_sig)) == 0 && errno == EILSEQ,
                  "MsiSIPGetSignedDataMsg fill ok=%d errno=%d", (int)ok, errno);

            ok = pRem(&si, 0);
            CHECK(ok && errno == EILSEQ, "MsiSIPRemoveSignedDataMsg ok=%d errno=%d", (int)ok, errno);
        }
    }

    /* CryptSIPRetrieveSubjectGuid + CryptSIPGetSealedDigest on our own PE */
    HMODULE hC32 = LoadLibraryA("crypt32.dll");
    CHECK(hC32 != NULL, "LoadLibrary(crypt32.dll) failed");
    if (hC32) {
        fn_CryptSIPRetrieveSubjectGuid pRetr =
            (fn_CryptSIPRetrieveSubjectGuid)GetProcAddress(hC32, "CryptSIPRetrieveSubjectGuid");
        fn_CryptSIPGetSealedDigest pSeal =
            (fn_CryptSIPGetSealedDigest)GetProcAddress(hC32, "CryptSIPGetSealedDigest");
        WCHAR self_path[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, self_path, MAX_PATH);

        if (pRetr) {
            GUID g = {0};
            errno = EILSEQ;
            BOOL ok = pRetr(self_path, NULL, &g);
            CHECK(ok && memcmp(&g, &kGuidPeSip, sizeof(g)) == 0 && errno == EILSEQ,
                  "CryptSIPRetrieveSubjectGuid(self) ok=%d errno=%d", (int)ok, errno);
            CHECK(!pRetr(self_path, NULL, (GUID *)ro_page), "CryptSIPRetrieveSubjectGuid RO should fail");
        }
        if (pSeal) {
            GUID pe_g = kGuidPeSip;
            SIP_SUBJECTINFO_ si;
            memset(&si, 0, sizeof(si));
            si.cbSize = sizeof(si);
            si.pgSubjectType = &pe_g;
            si.pwsFileName = self_path;
            si.DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1";

            static const BYTE sig_data[64] = "TitaniaH43CryptSIPSealedDigestChunkedPeekTest0123456789ABCDEF";
            DWORD dig_cb = 0;
            errno = EILSEQ;
            BOOL ok = pSeal(&si, sig_data, sizeof(sig_data), NULL, &dig_cb);
            CHECK(ok && dig_cb == 32 && errno == EILSEQ,
                  "CryptSIPGetSealedDigest size ok=%d cb=%lu errno=%d", (int)ok, (unsigned long)dig_cb, errno);

            /* RO pbDigest must fail without clobbering *pcbDigest */
            DWORD sent = 64;
            ok = pSeal(&si, sig_data, sizeof(sig_data), ro_page, &sent);
            CHECK(!ok && sent == 64, "CryptSIPGetSealedDigest RO pbDigest ok=%d sent=%lu", (int)ok, (unsigned long)sent);

            BYTE d1[32] = {0}, d2[32] = {0};
            DWORD c1 = sizeof(d1), c2 = sizeof(d2);
            errno = EILSEQ;
            ok = pSeal(&si, sig_data, sizeof(sig_data), d1, &c1) &&
                 pSeal(&si, sig_data, sizeof(sig_data), d2, &c2);
            CHECK(ok && c1 == 32 && c2 == 32 && memcmp(d1, d2, 32) == 0 && errno == EILSEQ,
                  "CryptSIPGetSealedDigest fill ok=%d errno=%d", (int)ok, errno);
        }
    }

    DeleteFileW(msi_path);
    VirtualFree(pair, 0, MEM_RELEASE);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_iphlpapi();
    test_ncrypt_dpapi_ng();
    test_ole32_storage();
    test_msisip_and_crypt_sip();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H43_P1_CNS_IPH_NCRYPT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H43_P1_CNS_IPH_NCRYPT_1440 OK\n");
    return 0;
}
