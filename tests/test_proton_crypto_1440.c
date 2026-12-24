/*
 * B30-PROTON-PREFIX-CRYPTO + H7 regression suite (8 P2 fixes):
 *   ct8        : CT-8  damaged/corrupt entries in Disallowed store fail closed (not silently skipped)
 *   tmr5       : TMR-5 crypt_chain root-CA offline backoff expires on CLOCK_BOOTTIME across suspend
 *   h7s8       : H7S-8 CryptAcquireContext(CRYPT_NEWKEYSET) long container stages temp dir + checks ENOSPC
 *   env6       : ENV-6 CallNtPowerInformation(ProcessorInformation) uses tt_ncpus() & tt_topo_cpu_id()
 *   eng3       : ENG-3 physical_disks falls back to device/name for mmcblk*, skipping boot* and rpmb
 *   ovl4       : OVL-4 overlapped WinUsb_ReadPipe/WritePipe/ControlTransfer return 997 & cancel/drain cleanly
 *   rh36_make / rh36_check : RH-36 --clone-prefix preserves file & directory xattrs (DOSATTRIB, SD, EA, ADS)
 *   sleep_pid  : helper process for PIDS-4 (packaging/steam/proton prefix_pids / prefix_kill)
 */
#define WIN32_LEAN_AND_MEAN
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <wincrypt.h>
#include <sddl.h>
#include <setupapi.h>
#include <winusb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_trust_fixtures.h"

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu) ", __LINE__, #c, (unsigned long)GetLastError()); \
        printf(__VA_ARGS__); printf("\n"); fails++; \
    } \
} while (0)

/* ================================================================== CT-8 */
static void cert_sha1_hex(PCCERT_CONTEXT c, char out[41])
{
    BYTE h[20] = { 0 };
    DWORD n = sizeof h;
    CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &n);
    for (int i = 0; i < 20; i++) sprintf(out + 2 * i, "%02X", h[i]);
    out[40] = '\0';
}

static void test_ct8(void)
{
    typedef BOOL (WINAPI *is_dis_t)(HCERTCHAINENGINE, PCCERT_CONTEXT);
    is_dis_t pIsDis = (is_dis_t)(void *)GetProcAddress(GetModuleHandleA("crypt32"), "I_CertChainEngineIsDisallowedCertificate");
    CHECK(pIsDis != NULL, "I_CertChainEngineIsDisallowedCertificate missing");
    if (!pIsDis) return;

    PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING, tr_fetch2_root, sizeof tr_fetch2_root);
    CHECK(cert != NULL, "create tr_fetch2_root failed");
    if (!cert) return;

    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, "Root");
    HCERTSTORE dis = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, "Disallowed");
    CHECK(root && dis, "open Root/Disallowed");
    if (!root || !dis) { CertFreeCertificateContext(cert); return; }

    CHECK(CertAddCertificateContextToStore(root, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "add Root");

    /* Clean cert: trusted, not disallowed */
    CERT_CHAIN_PARA para = { sizeof para };
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &para, 0, NULL, &ch) && ch, "clean chain");
    if (ch) {
        CHECK(ch->TrustStatus.dwErrorStatus == 0, "clean err=%#lx", (unsigned long)ch->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(ch);
    }
    CHECK(!pIsDis(NULL, cert), "clean cert should not be disallowed");

    /* Add cert to Disallowed -> explicitly distrusted & I_CertChainEngineIsDisallowedCertificate TRUE */
    CHECK(CertAddCertificateContextToStore(dis, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "add Disallowed");
    CHECK(CertControlStore(dis, 0, CERT_STORE_CTRL_RESYNC, NULL), "resync dis");
    CHECK(pIsDis(NULL, cert), "disallowed cert must report TRUE");
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &para, 0, NULL, &ch) && ch, "disallowed chain");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_EXPLICIT_DISTRUST) != 0,
              "expected EXPLICIT_DISTRUST, got %#lx", (unsigned long)ch->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(ch);
    }

    /* Corrupt the Disallowed entry's Blob in the registry (damaged entry!) */
    char hex[41];
    cert_sha1_hex(cert, hex);
    char keypath[256];
    snprintf(keypath, sizeof keypath, "Software\\Microsoft\\SystemCertificates\\Disallowed\\Certificates\\%s", hex);
    HKEY k = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, keypath, 0, KEY_ALL_ACCESS, &k) == 0, "open dis cert key");
    if (k) {
        BYTE junk[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        CHECK(RegSetValueExA(k, "Blob", 0, REG_BINARY, junk, sizeof junk) == 0, "write corrupt Blob");
        RegCloseKey(k);
    }
    /* Resync returns FALSE on damaged entry; CertGetCertificateChain MUST fail closed (NOT trust!) */
    BOOL rsync = CertControlStore(dis, 0, CERT_STORE_CTRL_RESYNC, NULL);
    CHECK(!rsync, "RESYNC on damaged Disallowed must fail");
    ch = (PCCERT_CHAIN_CONTEXT)1;
    SetLastError(0);
    BOOL gok = CertGetCertificateChain(NULL, cert, NULL, NULL, &para, 0, NULL, &ch);
    DWORD gle = GetLastError();
    CHECK(!gok && ch == NULL && gle == ERROR_INVALID_DATA,
          "damaged Disallowed must fail chain with ERROR_INVALID_DATA (ok=%d ch=%p gle=%lu)", gok, (void *)ch, (unsigned long)gle);
    if (gok && ch) CertFreeCertificateChain(ch);
    CHECK(pIsDis(NULL, cert), "damaged Disallowed must fail closed in I_CertChainEngineIsDisallowedCertificate");

    /* Also test 0-byte truncated Blob */
    if (RegOpenKeyExA(HKEY_CURRENT_USER, keypath, 0, KEY_ALL_ACCESS, &k) == 0) {
        BYTE dummy = 0;
        CHECK(RegSetValueExA(k, "Blob", 0, REG_BINARY, &dummy, 0) == 0, "write empty Blob");
        RegCloseKey(k);
    }
    ch = NULL;
    SetLastError(0);
    gok = CertGetCertificateChain(NULL, cert, NULL, NULL, &para, 0, NULL, &ch);
    CHECK(!gok && GetLastError() == ERROR_INVALID_DATA, "0-byte Blob must fail closed (ok=%d gle=%lu)", gok, (unsigned long)GetLastError());
    if (gok && ch) CertFreeCertificateChain(ch);
    CHECK(pIsDis(NULL, cert), "0-byte Blob must report disallowed");

    /* Remove the damaged key -> trust recovers cleanly */
    CHECK(RegDeleteTreeA(HKEY_CURRENT_USER, keypath) == 0, "delete corrupt key");
    CHECK(CertControlStore(dis, 0, CERT_STORE_CTRL_RESYNC, NULL), "resync after cleanup");
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &para, 0, NULL, &ch) && ch, "recovered chain");
    if (ch) {
        CHECK(ch->TrustStatus.dwErrorStatus == 0, "recovered err=%#lx", (unsigned long)ch->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(ch);
    }
    CHECK(!pIsDis(NULL, cert), "recovered cert not disallowed");

    /* Clean up Root entry so sibling tests in the same prefix start clean */
    PCCERT_CONTEXT in_root = CertFindCertificateInStore(root, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, cert, NULL);
    if (in_root) CertDeleteCertificateFromStore(in_root);

    CertCloseStore(dis, 0);
    CertCloseStore(root, 0);
    CertFreeCertificateContext(cert);
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 ct8 OK\n");
}

/* ================================================================== TMR-5 */
struct tmr5_srv {
    SOCKET lsock;
    volatile LONG hits;
    volatile LONG stop;
};

static DWORD WINAPI tmr5_server_thread(void *arg)
{
    struct tmr5_srv *s = (struct tmr5_srv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->lsock, &rfds);
        struct timeval tv = { 0, 50000 };
        int r = select(0, &rfds, NULL, NULL, &tv);
        if (r <= 0) continue;
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        InterlockedIncrement(&s->hits);
        char req[1024];
        recv(c, req, sizeof req, 0);
        char hdr[256];
        int hlen = snprintf(hdr, sizeof hdr,
            "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
            (unsigned)sizeof tr_fetch2_root);
        send(c, hdr, hlen, 0);
        send(c, (const char *)tr_fetch2_root, (int)sizeof tr_fetch2_root, 0);
        closesocket(c);
    }
    return 0;
}

static void test_tmr5(void)
{
    typedef BOOL (WINAPI *slept_t)(int);
    HMODULE u32 = LoadLibraryA("user32.dll");
    slept_t pSlept = u32 ? (slept_t)(void *)GetProcAddress(u32, "TitaniaTestSlept") : NULL;
    CHECK(pSlept != NULL, "TitaniaTestSlept missing (need TITANIA_TEST_HOOKS=1)");
    if (!pSlept) return;

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    /* Reserve a free ephemeral port, then close it so connect gets ECONNREFUSED (FETCH_UNREACHABLE) */
    SOCKET probe = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sin = { 0 };
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    int slen = sizeof sin;
    CHECK(bind(probe, (struct sockaddr *)&sin, sizeof sin) == 0, "bind probe");
    CHECK(getsockname(probe, (struct sockaddr *)&sin, &slen) == 0, "getsockname");
    int port = ntohs(sin.sin_port);
    closesocket(probe);

    static const WCHAR autoupd[] = L"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate";
    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%d", port);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, autoupd, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0, "open autoupd");
    if (!hk) return;
    CHECK(RegSetValueExW(hk, L"RootDirUrl", 0, REG_SZ, (const BYTE *)url, (DWORD)(wcslen(url) + 1) * 2) == 0, "set RootDirUrl");

    PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, tr_fetch2_leaf, sizeof tr_fetch2_leaf);
    CHECK(leaf != NULL, "create tr_fetch2_leaf");
    if (!leaf) { RegCloseKey(hk); return; }

    /* Step 1: port closed -> FETCH_UNREACHABLE sets 5-minute offline backoff */
    CERT_CHAIN_PARA para = { sizeof para };
    para.dwUrlRetrievalTimeout = 2000;
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, NULL, &para, 0, NULL, &ch) && ch, "offline chain 1");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) != 0, "expected partial chain offline");
        CertFreeCertificateChain(ch);
    }

    /* Step 2: start server on that same port; while still within backoff, 0 hits expected */
    struct tmr5_srv srv = { INVALID_SOCKET, 0, 0 };
    srv.lsock = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(srv.lsock, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes);
    sin.sin_port = htons((u_short)port);
    CHECK(bind(srv.lsock, (struct sockaddr *)&sin, sizeof sin) == 0 && listen(srv.lsock, 4) == 0, "listen port %d", port);
    HANDLE sth = CreateThread(NULL, 0, tmr5_server_thread, &srv, 0, NULL);

    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, NULL, &para, 0, NULL, &ch) && ch, "backoff chain 2");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) != 0, "still partial during backoff");
        CertFreeCertificateChain(ch);
    }
    CHECK(InterlockedCompareExchange(&srv.hits, 0, 0) == 0, "backoff must suppress request (hits=%ld)", srv.hits);

    /* Step 3: simulate 5m 1s host suspend (CLOCK_BOOTTIME advances, CLOCK_MONOTONIC does NOT) */
    CHECK(pSlept(301000), "TitaniaTestSlept(301000)");
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, NULL, &para, 0, NULL, &ch) && ch, "post-suspend chain 3");
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 2 &&
              !(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT)),
              "post-suspend root fetch failed (cElem=%lu err=%#lx hits=%ld)",
              (unsigned long)ch->rgpChain[0]->cElement, (unsigned long)ch->TrustStatus.dwErrorStatus, srv.hits);
        CertFreeCertificateChain(ch);
    }
    CHECK(InterlockedCompareExchange(&srv.hits, 0, 0) >= 1, "expected root fetch after suspend (hits=%ld)", srv.hits);

    pSlept(0);
    InterlockedExchange(&srv.stop, 1);
    closesocket(srv.lsock);
    WaitForSingleObject(sth, 3000);
    CloseHandle(sth);
    RegDeleteValueW(hk, L"RootDirUrl");
    RegCloseKey(hk);
    CertFreeCertificateContext(leaf);
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 tmr5 OK\n");
}

/* ================================================================== H7S-8 */
static void set_capi_fault(const char *win_path, const char *mode)
{
    if (!mode || !*mode) { DeleteFileA(win_path); return; }
    HANDLE h = CreateFileA(win_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD bw = 0;
        WriteFile(h, mode, 1, &bw, NULL);
        CloseHandle(h);
    }
}

static void test_h7s8(const char *fault_win_path)
{
    CHECK(fault_win_path && *fault_win_path, "missing fault file path");
    if (!fault_win_path || !*fault_win_path) return;
    char cname[140];
    memset(cname, 'a', 120);
    memcpy(cname, "h7s8_long_", 10);
    cname[120] = '\0';

    /* Phase 1: write() ENOSPC -> CryptAcquireContext(CRYPT_NEWKEYSET) MUST fail & leave no dir */
    set_capi_fault(fault_win_path, "w");
    HCRYPTPROV prov = (HCRYPTPROV)0x1234;
    SetLastError(0);
    BOOL ok = CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_NEWKEYSET);
    DWORD gle = GetLastError();
    CHECK(!ok && prov == 0, "ENOSPC on write must fail (ok=%d prov=%p gle=%#lx)", ok, (void *)prov, (unsigned long)gle);

    /* Ensure no poisoned container directory was left behind */
    set_capi_fault(fault_win_path, NULL);
    prov = 0;
    SetLastError(0);
    ok = CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, 0);
    CHECK(!ok && GetLastError() == (DWORD)NTE_BAD_KEYSET,
          "poisoned container dir remained after write ENOSPC (ok=%d gle=%#lx)", ok, (unsigned long)GetLastError());
    if (ok && prov) CryptReleaseContext(prov, 0);

    /* Phase 2: close(nfd) ENOSPC -> MUST also fail & leave no dir */
    set_capi_fault(fault_win_path, "c");
    prov = (HCRYPTPROV)0x1234;
    SetLastError(0);
    ok = CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_NEWKEYSET);
    CHECK(!ok && prov == 0, "ENOSPC on close must fail (ok=%d prov=%p gle=%#lx)", ok, (void *)prov, (unsigned long)GetLastError());

    set_capi_fault(fault_win_path, NULL);
    prov = 0;
    SetLastError(0);
    ok = CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, 0);
    CHECK(!ok && GetLastError() == (DWORD)NTE_BAD_KEYSET,
          "poisoned container dir remained after close ENOSPC (ok=%d gle=%#lx)", ok, (unsigned long)GetLastError());
    if (ok && prov) CryptReleaseContext(prov, 0);

    /* Phase 3: Retry CRYPT_NEWKEYSET without ENOSPC -> succeeds, no NTE_EXISTS, PP_ENUMCONTAINERS sees it */
    prov = 0;
    CHECK(CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_NEWKEYSET) && prov != 0,
          "retry CRYPT_NEWKEYSET after ENOSPC must succeed");
    if (prov) {
        /* Second CRYPT_NEWKEYSET on existing container must fail with NTE_EXISTS */
        HCRYPTPROV dup = 0;
        SetLastError(0);
        BOOL dok = CryptAcquireContextA(&dup, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_NEWKEYSET);
        CHECK(!dok && GetLastError() == (DWORD)NTE_EXISTS, "duplicate NEWKEYSET must fail NTE_EXISTS (ok=%d gle=%#lx)", dok, (unsigned long)GetLastError());
        if (dok && dup) CryptReleaseContext(dup, 0);

        /* Enumerate containers and verify full 120-char name is present (and no .tmp leaked) */
        int found = 0, bad_tmp = 0;
        DWORD fl = CRYPT_FIRST;
        for (;;) {
            char buf[512] = { 0 };
            DWORD len = sizeof buf;
            if (!CryptGetProvParam(prov, PP_ENUMCONTAINERS, (BYTE *)buf, &len, fl)) break;
            fl = CRYPT_NEXT;
            if (!strcmp(buf, cname)) found = 1;
            if (buf[0] == '.') bad_tmp = 1;
        }
        CHECK(found && !bad_tmp, "PP_ENUMCONTAINERS found=%d bad_tmp=%d", found, bad_tmp);
        CryptReleaseContext(prov, 0);
        CHECK(CryptAcquireContextA(&prov, cname, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_DELETEKEYSET), "delete keyset");
    }
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 h7s8 OK\n");
}

/* ================================================================== ENV-6 */
typedef struct {
    ULONG Number;
    ULONG MaxMhz;
    ULONG CurrentMhz;
    ULONG MhzLimit;
    ULONG MaxIdleState;
    ULONG CurrentIdleState;
} PROC_POWER_INFO_T;

static void test_env6(void)
{
    typedef LONG (WINAPI *cnpi_t)(int, void *, ULONG, void *, ULONG);
    HMODULE pp = LoadLibraryA("powrprof.dll");
    cnpi_t pCall = pp ? (cnpi_t)(void *)GetProcAddress(pp, "CallNtPowerInformation") : NULL;
    CHECK(pCall != NULL, "CallNtPowerInformation missing");
    if (!pCall) return;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD n = si.dwNumberOfProcessors;
    CHECK(n >= 1 && n <= 2, "expected pinned 1..2 CPUs, got %lu", (unsigned long)n);

    PROC_POWER_INFO_T info[4];
    memset(info, 0, sizeof info);
    ULONG need = n * (ULONG)sizeof(PROC_POWER_INFO_T);

    /* Exact buffer for GetSystemInfo processors must succeed */
    LONG st = pCall(11 /* ProcessorInformation */, NULL, 0, info, need);
    CHECK(st == 0, "ProcessorInformation(n=%lu, bytes=%lu) failed st=%#lx", (unsigned long)n, (unsigned long)need, (unsigned long)st);
    if (st == 0) {
        for (DWORD i = 0; i < n; i++) {
            CHECK(info[i].Number == i, "cpu[%lu].Number=%lu", (unsigned long)i, (unsigned long)info[i].Number);
            CHECK(info[i].MaxMhz > 0 && info[i].CurrentMhz > 0 && info[i].MhzLimit > 0,
                  "cpu[%lu] mhz max=%lu cur=%lu lim=%lu",
                  (unsigned long)i, (unsigned long)info[i].MaxMhz, (unsigned long)info[i].CurrentMhz, (unsigned long)info[i].MhzLimit);
        }
    }

    /* Undersized buffer must still return STATUS_BUFFER_TOO_SMALL (0xC0000023) */
    LONG st2 = pCall(11, NULL, 0, info, need - 1);
    CHECK((ULONG)st2 == 0xC0000023u, "undersized buffer expected 0xC0000023, got %#lx", (unsigned long)st2);
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 env6 OK\n");
}

/* ================================================================== ENG-3 */
static void test_eng3(void)
{
    HANDLE h0 = CreateFileA("\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h0 != INVALID_HANDLE_VALUE, "PhysicalDrive0 (mmcblk0) must open");
    if (h0 != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY q = { StorageDeviceProperty, PropertyStandardQuery, { 0 } };
        BYTE buf[512] = { 0 };
        DWORD got = 0;
        CHECK(DeviceIoControl(h0, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL), "StorageDeviceProperty");
        STORAGE_DEVICE_DESCRIPTOR *desc = (STORAGE_DEVICE_DESCRIPTOR *)buf;
        CHECK(desc->BusType == BusTypeSd, "expected BusTypeSd(12), got %d", (int)desc->BusType);
        const char *prod = desc->ProductIdOffset ? (const char *)(buf + desc->ProductIdOffset) : "";
        CHECK(strstr(prod, "SD64G") != NULL, "expected model SD64G, got '%s'", prod);
        CloseHandle(h0);
    }

    /* mmcblk0boot0 and mmcblk0rpmb must NOT appear as PhysicalDrive1 */
    SetLastError(0);
    HANDLE h1 = CreateFileA("\\\\.\\PhysicalDrive1", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "boot0/rpmb must be skipped (h1=%p gle=%lu)", (void *)h1, (unsigned long)GetLastError());
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);

    /* \\.\C: seek penalty & device number must work on mmcblk0p1 */
    HANDLE hc = CreateFileA("\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "open \\\\.\\C:");
    if (hc != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY q = { StorageDeviceSeekPenaltyProperty, PropertyStandardQuery, { 0 } };
        DEVICE_SEEK_PENALTY_DESCRIPTOR sp = { 0 };
        DWORD got = 0;
        CHECK(DeviceIoControl(hc, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, &sp, sizeof sp, &got, NULL) && !sp.IncursSeekPenalty,
              "C: seek penalty failed or nonzero (incurs=%d)", (int)sp.IncursSeekPenalty);
        STORAGE_DEVICE_NUMBER dn = { 0 };
        got = 0;
        CHECK(DeviceIoControl(hc, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &dn, sizeof dn, &got, NULL) && dn.DeviceNumber == 0,
              "C: device number failed or != 0 (num=%lu)", (unsigned long)dn.DeviceNumber);
        CloseHandle(hc);
    }
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 eng3 OK\n");
}

/* ================================================================== OVL-4 */
struct ovl4_th_ctx {
    WINUSB_INTERFACE_HANDLE iface;
    HANDLE dev;
    OVERLAPPED ov;
    UCHAR buf[64];
    HANDLE started;
};

static DWORD WINAPI ovl4_exit_thread(void *arg)
{
    struct ovl4_th_ctx *c = (struct ovl4_th_ctx *)arg;
    BOOL ok = WinUsb_ReadPipe(c->iface, 0x81, c->buf, sizeof c->buf, NULL, &c->ov);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_IO_PENDING, "thread ReadPipe expected 997, got ok=%d gle=%lu", ok, (unsigned long)gle);
    SetEvent(c->started);
    /* Exit immediately while overlapped ReadPipe is still pending -> IoCancelThreadIo must cancel & drain */
    return 0;
}

static void test_ovl4(void)
{
    static const GUID usb_guid = { 0xa5dcbf10, 0x6530, 0x11d2, { 0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed } };
    HDEVINFO di = SetupDiGetClassDevsA(&usb_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(di != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsA");
    if (di == INVALID_HANDLE_VALUE) return;

    char dev_path[512] = { 0 };
    SP_DEVICE_INTERFACE_DATA did = { sizeof did };
    for (DWORD idx = 0; SetupDiEnumDeviceInterfaces(di, NULL, &usb_guid, idx, &did); idx++) {
        BYTE dbuf[sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A) + 512];
        PSP_DEVICE_INTERFACE_DETAIL_DATA_A det = (PSP_DEVICE_INTERFACE_DETAIL_DATA_A)dbuf;
        det->cbSize = sizeof(*det);
        if (SetupDiGetDeviceInterfaceDetailA(di, &did, det, sizeof dbuf, NULL, NULL)) {
            if (strstr(det->DevicePath, "vid_1234") || strstr(det->DevicePath, "VID_1234")) {
                strncpy(dev_path, det->DevicePath, sizeof dev_path - 1);
                break;
            }
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    CHECK(dev_path[0] != '\0', "fake USB device vid_1234&pid_5678 not found");
    if (!dev_path[0]) return;

    HANDLE dev = CreateFileA(dev_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dev != INVALID_HANDLE_VALUE, "CreateFileA(%s)", dev_path);
    if (dev == INVALID_HANDLE_VALUE) return;

    WINUSB_INTERFACE_HANDLE iface = NULL;
    CHECK(WinUsb_Initialize(dev, &iface) && iface != NULL, "WinUsb_Initialize");
    if (!iface) { CloseHandle(dev); return; }

    /* 1. Async WinUsb_ReadPipe returns 997 immediately, completes with 16 bytes */
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    UCHAR rbuf[64] = { 0 };
    ULONGLONG t0 = GetTickCount64();
    SetLastError(0);
    BOOL ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 16, NULL, &ov);
    DWORD gle = GetLastError();
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(!ok && gle == ERROR_IO_PENDING && dt < 250, "ReadPipe(16) expected 997 fast (ok=%d gle=%lu dt=%llu)", ok, (unsigned long)gle, dt);
    DWORD got = 0;
    CHECK(WinUsb_GetOverlappedResult(iface, &ov, &got, TRUE) && got == 16 && !memcmp(rbuf, "WINUSB_IN_OK____", 16),
          "ReadPipe completion mismatch (got=%lu)", (unsigned long)got);

    /* 2. Async WinUsb_WritePipe returns 997 immediately, completes with 12 bytes */
    UCHAR wbuf[12] = "HELLO_WINUSB";
    ResetEvent(ov.hEvent);
    SetLastError(0);
    ok = WinUsb_WritePipe(iface, 0x01, wbuf, 12, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "WritePipe expected 997 (ok=%d gle=%lu)", ok, (unsigned long)GetLastError());
    got = 0;
    CHECK(WinUsb_GetOverlappedResult(iface, &ov, &got, TRUE) && got == 12, "WritePipe completion got=%lu", (unsigned long)got);

    /* 3. Async WinUsb_ControlTransfer (IN & OUT) return 997 and complete with payload */
    WINUSB_SETUP_PACKET sp_in = { 0xC0, 0xAA, 0, 0, 8 };
    UCHAR cbuf[16] = { 0 };
    ResetEvent(ov.hEvent);
    SetLastError(0);
    ok = WinUsb_ControlTransfer(iface, sp_in, cbuf, 8, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ControlTransfer IN expected 997 (ok=%d gle=%lu)", ok, (unsigned long)GetLastError());
    got = 0;
    CHECK(WinUsb_GetOverlappedResult(iface, &ov, &got, TRUE) && got == 8 && !memcmp(cbuf, "CTRL_OK!", 8),
          "ControlTransfer IN mismatch (got=%lu)", (unsigned long)got);

    WINUSB_SETUP_PACKET sp_out = { 0x40, 0xCC, 0, 0, 4 };
    UCHAR cout[4] = { 1, 2, 3, 4 };
    ResetEvent(ov.hEvent);
    SetLastError(0);
    ok = WinUsb_ControlTransfer(iface, sp_out, cout, 4, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ControlTransfer OUT expected 997");
    got = 0;
    CHECK(WinUsb_GetOverlappedResult(iface, &ov, &got, TRUE) && got == 4, "ControlTransfer OUT got=%lu", (unsigned long)got);

    /* 3b. Failing USBDEVFS_SUBMITURB must NOT leave ov.Internal stuck at STATUS_PENDING (review #1) */
    WINUSB_SETUP_PACKET sp_fail = { 0xC0, 0xEE, 0, 0, 8 };
    ResetEvent(ov.hEvent);
    ov.Internal = 0;
    SetLastError(0);
    ok = WinUsb_ControlTransfer(iface, sp_fail, cbuf, 8, NULL, &ov);
    CHECK(!ok && GetLastError() != ERROR_IO_PENDING, "failing SUBMITURB must fail immediately (ok=%d gle=%lu)", ok, (unsigned long)GetLastError());
    CHECK(ov.Internal != (ULONG_PTR)0x103u, "failing SUBMITURB left ov.Internal=STATUS_PENDING (%#lx)", (unsigned long)ov.Internal);
    got = 99;
    CHECK(!WinUsb_GetOverlappedResult(iface, &ov, &got, FALSE) && GetLastError() != ERROR_IO_INCOMPLETE,
          "failing SUBMITURB GetOverlappedResult still pending (gle=%lu)", (unsigned long)GetLastError());

    /* 3c. Oversized transfer (> INT_MAX) rejected cleanly with ERROR_INVALID_PARAMETER (review #2) */
    SetLastError(0);
    ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 0x80000001u, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "buf_len > INT_MAX expected 87 (ok=%d gle=%lu)", ok, (unsigned long)GetLastError());

    /* 3d. Timeout vs completion race: URB completing with status=0 on DISCARDURB must succeed (review #5) */
    ULONG to_ms = 30;
    CHECK(WinUsb_SetPipePolicy(iface, 0, 3 /* PIPE_TRANSFER_TIMEOUT */, sizeof to_ms, &to_ms), "SetPipePolicy ep0 timeout");
    WINUSB_SETUP_PACKET sp_race = { 0xC0, 0xDD, 0, 0, 4 };
    memset(cbuf, 0, sizeof cbuf);
    ResetEvent(ov.hEvent);
    SetLastError(0);
    ok = WinUsb_ControlTransfer(iface, sp_race, cbuf, 4, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "timeout-race ControlTransfer expected 997 (ok=%d gle=%lu)", ok, (unsigned long)GetLastError());
    got = 0;
    CHECK(WinUsb_GetOverlappedResult(iface, &ov, &got, TRUE) && got == 4 && !memcmp(cbuf, "DONE", 4),
          "timeout-race completed URB must not be discarded (got=%lu gle=%lu)", (unsigned long)got, (unsigned long)GetLastError());
    to_ms = 0;
    CHECK(WinUsb_SetPipePolicy(iface, 0, 3 /* PIPE_TRANSFER_TIMEOUT */, sizeof to_ms, &to_ms), "clear ep0 timeout");

    /* 4. Held ReadPipe (64B) cancelled by WinUsb_AbortPipe -> 995 */
    ResetEvent(ov.hEvent);
    SetLastError(0);
    ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 64, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "held ReadPipe expected 997");
    CHECK(WinUsb_AbortPipe(iface, 0x81), "WinUsb_AbortPipe");
    got = 99;
    SetLastError(0);
    ok = WinUsb_GetOverlappedResult(iface, &ov, &got, FALSE);
    CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED && got == 0,
          "AbortPipe result expected 995/0 (ok=%d gle=%lu got=%lu)", ok, (unsigned long)GetLastError(), (unsigned long)got);

    /* 5. Two held transfers: CancelIoEx(dev, &ov1) cancels only ov1, then CancelIoEx(dev, NULL) cancels ov2 */
    OVERLAPPED ov2 = { 0 };
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ResetEvent(ov.hEvent);
    ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 64, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ov1 ReadPipe 997");
    WINUSB_SETUP_PACKET sp_hold = { 0xC0, 0xBB, 0, 0, 8 };
    ok = WinUsb_ControlTransfer(iface, sp_hold, cbuf, 8, NULL, &ov2);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ov2 ControlTransfer 997");
    CHECK(CancelIoEx(dev, &ov), "CancelIoEx(dev, &ov1)");
    SetLastError(0);
    CHECK(!WinUsb_GetOverlappedResult(iface, &ov, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "ov1 aborted");
    SetLastError(0);
    CHECK(!WinUsb_GetOverlappedResult(iface, &ov2, &got, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE, "ov2 still pending");
    CHECK(CancelIoEx(dev, NULL), "CancelIoEx(dev, NULL)");
    SetLastError(0);
    CHECK(!WinUsb_GetOverlappedResult(iface, &ov2, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "ov2 aborted");

    /* 6. Thread exit (IoCancelThreadIo) cancels & drains pending ReadPipe */
    struct ovl4_th_ctx tctx;
    memset(&tctx, 0, sizeof tctx);
    tctx.iface = iface;
    tctx.dev = dev;
    tctx.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    tctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, ovl4_exit_thread, &tctx, 0, NULL);
    CHECK(th != NULL, "CreateThread ovl4");
    if (th) {
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "thread exit wait");
        CloseHandle(th);
        SetLastError(0);
        CHECK(!WinUsb_GetOverlappedResult(iface, &tctx.ov, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "thread-exit ReadPipe expected 995 (gle=%lu)", (unsigned long)GetLastError());
    }
    CloseHandle(tctx.ov.hEvent);
    CloseHandle(tctx.started);

    /* 7. WinUsb_Free cancels & drains pending ReadPipe */
    ResetEvent(ov.hEvent);
    ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 64, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pre-Free ReadPipe 997");
    CHECK(WinUsb_Free(iface), "WinUsb_Free");
    SetLastError(0);
    CHECK(!GetOverlappedResult(dev, &ov, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "Free-cancelled ReadPipe expected 995 (gle=%lu)", (unsigned long)GetLastError());

    /* 8. CloseHandle(dev) cancels & drains pending ReadPipe */
    iface = NULL;
    CHECK(WinUsb_Initialize(dev, &iface) && iface != NULL, "WinUsb_Initialize 2");
    if (iface) {
        ResetEvent(ov.hEvent);
        ok = WinUsb_ReadPipe(iface, 0x81, rbuf, 64, NULL, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pre-CloseHandle ReadPipe 997");
        CHECK(CloseHandle(dev), "CloseHandle(dev)");
        CHECK(ov.Internal == (ULONG_PTR)0xC0000120u, "CloseHandle drained ov.Internal=%#lx", (unsigned long)ov.Internal);
        CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0, "CloseHandle signaled hEvent");
        CHECK(WinUsb_Free(iface), "WinUsb_Free after CloseHandle");
    } else {
        CloseHandle(dev);
    }

    CloseHandle(ov2.hEvent);
    CloseHandle(ov.hEvent);
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 ovl4 OK\n");
}

/* ================================================================== RH-36 */
typedef struct {
    ULONG NextEntryOffset;
    UCHAR Flags;
    UCHAR EaNameLength;
    USHORT EaValueLength;
    CHAR EaName[1];
} FILE_FULL_EA_INFO_T;

typedef struct {
    union { LONG Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

static void test_rh36(int make)
{
    typedef LONG (WINAPI *set_ea_t)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG);
    typedef LONG (WINAPI *qry_ea_t)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG, BOOLEAN);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    set_ea_t pSetEa = (set_ea_t)(void *)GetProcAddress(nt, "NtSetEaFile");
    qry_ea_t pQryEa = (qry_ea_t)(void *)GetProcAddress(nt, "NtQueryEaFile");

    const char *dir = "C:\\rh36_dir";
    const char *file = "C:\\rh36_dir\\file.bin";
    const char *ads = "C:\\rh36_dir\\file.bin:alt";
    const DWORD want_file_attr = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY;
    const DWORD want_dir_attr = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;

    if (make) {
        CHECK(CreateDirectoryA(dir, NULL), "CreateDirectoryA");
        HANDLE hf = CreateFileA(file, GENERIC_READ | GENERIC_WRITE | WRITE_DAC, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create file.bin");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            CHECK(WriteFile(hf, "RH36DATA", 8, &bw, NULL) && bw == 8, "write file.bin");
            if (pSetEa) {
                BYTE eabuf[64] = { 0 };
                FILE_FULL_EA_INFO_T *ea = (FILE_FULL_EA_INFO_T *)eabuf;
                ea->EaNameLength = 4;
                ea->EaValueLength = 5;
                memcpy(ea->EaName, "TTEA", 5);
                memcpy(ea->EaName + 5, "VAL36", 5);
                IO_STATUS_BLOCK_T iosb = { { 0 }, 0 };
                LONG st = pSetEa(hf, &iosb, eabuf, 8 + 5 + 5);
                CHECK(st == 0, "NtSetEaFile st=%#lx", (unsigned long)st);
            }
            CloseHandle(hf);
        }
        /* Write ADS stream */
        HANDLE ha = CreateFileA(ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(ha != INVALID_HANDLE_VALUE, "create ADS");
        if (ha != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            CHECK(WriteFile(ha, "ADS_OK", 6, &bw, NULL) && bw == 6, "write ADS");
            CloseHandle(ha);
        }
        /* Custom DACL on file */
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FRFW;;;WD)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, NULL), "SDDL");
        if (sd) {
            CHECK(SetFileSecurityA(file, DACL_SECURITY_INFORMATION, sd), "SetFileSecurityA file");
            CHECK(SetFileSecurityA(dir, DACL_SECURITY_INFORMATION, sd), "SetFileSecurityA dir");
            LocalFree(sd);
        }
        /* DOS attributes (hidden + system + readonly on file, hidden + system on dir) */
        CHECK(SetFileAttributesA(file, want_file_attr), "SetFileAttributesA file");
        CHECK(SetFileAttributesA(dir, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), "SetFileAttributesA dir");
        if (!fails) printf("TEST_PROTON_CRYPTO_1440 rh36_make OK\n");
        return;
    }

    /* Verify cloned prefix preserved ALL xattrs */
    DWORD fa = GetFileAttributesA(file);
    DWORD da = GetFileAttributesA(dir);
    CHECK(fa != INVALID_FILE_ATTRIBUTES && (fa & want_file_attr) == want_file_attr,
          "cloned file attrs=%#lx want=%#lx", (unsigned long)fa, (unsigned long)want_file_attr);
    CHECK(da != INVALID_FILE_ATTRIBUTES && (da & want_dir_attr) == want_dir_attr,
          "cloned dir attrs=%#lx want=%#lx", (unsigned long)da, (unsigned long)want_dir_attr);

    /* Verify custom DACL survived on file and dir */
    BYTE sdbuf[512] = { 0 };
    DWORD sdneed = 0;
    CHECK(GetFileSecurityA(file, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, &sdneed), "GetFileSecurityA file");
    LPSTR sddl = NULL;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(sdbuf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, NULL)) {
        CHECK(strstr(sddl, "WD") != NULL && strstr(sddl, "BA") != NULL, "cloned file DACL sddl='%s'", sddl);
        LocalFree(sddl);
    } else {
        CHECK(0, "ConvertSD file");
    }

    sdneed = 0;
    CHECK(GetFileSecurityA(dir, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, &sdneed), "GetFileSecurityA dir");
    sddl = NULL;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(sdbuf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, NULL)) {
        CHECK(strstr(sddl, "WD") != NULL && strstr(sddl, "BA") != NULL, "cloned dir DACL sddl='%s'", sddl);
        LocalFree(sddl);
    } else {
        CHECK(0, "ConvertSD dir");
    }

    /* Verify EA survived */
    HANDLE hf = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open cloned file");
    if (hf != INVALID_HANDLE_VALUE) {
        if (pQryEa) {
            BYTE qbuf[128] = { 0 };
            IO_STATUS_BLOCK_T iosb = { { 0 }, 0 };
            LONG st = pQryEa(hf, &iosb, qbuf, sizeof qbuf, FALSE, NULL, 0, NULL, TRUE);
            FILE_FULL_EA_INFO_T *ea = (FILE_FULL_EA_INFO_T *)qbuf;
            CHECK(st == 0 && ea->EaNameLength == 4 && ea->EaValueLength == 5 &&
                  !memcmp(ea->EaName, "TTEA", 4) && !memcmp(ea->EaName + 5, "VAL36", 5),
                  "cloned EA mismatch st=%#lx nlen=%u vlen=%u", (unsigned long)st, ea->EaNameLength, ea->EaValueLength);
        }
        CloseHandle(hf);
    }

    /* Verify ADS stream & stream mark survived */
    HANDLE ha = CreateFileA(ads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "open cloned ADS");
    if (ha != INVALID_HANDLE_VALUE) {
        char abuf[16] = { 0 };
        DWORD br = 0;
        CHECK(ReadFile(ha, abuf, sizeof abuf, &br, NULL) && br == 6 && !memcmp(abuf, "ADS_OK", 6),
              "cloned ADS content mismatch br=%lu", (unsigned long)br);
        CloseHandle(ha);
    }
    if (!fails) printf("TEST_PROTON_CRYPTO_1440 rh36_check OK\n");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "ct8")) test_ct8();
    else if (!strcmp(mode, "tmr5")) test_tmr5();
    else if (!strcmp(mode, "h7s8")) test_h7s8(argc > 2 ? argv[2] : "");
    else if (!strcmp(mode, "env6")) test_env6();
    else if (!strcmp(mode, "eng3")) test_eng3();
    else if (!strcmp(mode, "ovl4")) test_ovl4();
    else if (!strcmp(mode, "rh36_make")) test_rh36(1);
    else if (!strcmp(mode, "rh36_check")) test_rh36(0);
    else if (!strcmp(mode, "sleep_pid")) { printf("READY\n"); fflush(stdout); Sleep(30000); return 0; }
    else { printf("unknown mode: %s\n", mode); return 2; }
    return fails ? 1 : 0;
}
