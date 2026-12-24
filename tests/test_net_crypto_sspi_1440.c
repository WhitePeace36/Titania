/* Wave 1440: NET-CRYPTO-SSPI regression tests (SCALE-10, CT-10, SP-2).
 * Usage: test_net_crypto_sspi_1440.exe [scale10 | ct10 | sp2] */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include "raises.h"

typedef LONG NCS_NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } NCS_UNICODE_STRING;
typedef struct { ULONG Length; HANDLE RootDirectory; NCS_UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } NCS_OBJECT_ATTRIBUTES;
typedef struct { union { NCS_NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } NCS_IO_STATUS_BLOCK;
#pragma pack(push, 4)
typedef struct { SOCKET s; int flags, status; } NCS_AFD_ENT;
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; BYTE pad[3]; NCS_AFD_ENT e[4]; } NCS_AFD_POLL_BUF;
#pragma pack(pop)
#define NCS_AFD_PSIZE(n) ((ULONG)(offsetof(NCS_AFD_POLL_BUF, e) + (size_t)(n) * sizeof(NCS_AFD_ENT)))
typedef NCS_NTSTATUS (NTAPI *pfn_NtOpenFile)(HANDLE *, ACCESS_MASK, NCS_OBJECT_ATTRIBUTES *, NCS_IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NCS_NTSTATUS (NTAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, NCS_IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu/%#lx)\n", GetLastError(), GetLastError()); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== SCALE-10 */

typedef struct {
    int idx;
    int iters;
    HANDLE start_ev;
    volatile LONG *ready;
    int fails;
} ScaleWorker;

static DWORD WINAPI scale_fifo_worker(void *arg)
{
    ScaleWorker *w = (ScaleWorker *)arg;
    SOCKET rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rx == INVALID_SOCKET || tx == INVALID_SOCKET) { w->fails++; return 1; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(rx, (struct sockaddr *)&addr, sizeof addr) != 0) { w->fails++; closesocket(rx); closesocket(tx); return 1; }
    int alen = sizeof addr;
    getsockname(rx, (struct sockaddr *)&addr, &alen);
    HANDLE iocp = CreateIoCompletionPort((HANDLE)rx, NULL, (ULONG_PTR)(w->idx + 1), 1);
    if (!iocp) { w->fails++; closesocket(rx); closesocket(tx); return 1; }

    InterlockedIncrement(w->ready);
    WaitForSingleObject(w->start_ev, INFINITE);

    for (int i = 0; i < w->iters; i++) {
        DWORD sbuf[2] = { (DWORD)w->idx, (DWORD)i };
        DWORD rbuf[2] = { ~0u, ~0u };
        WSABUF wb = { sizeof rbuf, (char *)rbuf };
        DWORD flags = 0, got = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        int r = WSARecv(rx, &wb, 1, &got, &flags, &ov, NULL);
        if (r == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) { w->fails++; break; }
        if (sendto(tx, (const char *)sbuf, sizeof sbuf, 0, (struct sockaddr *)&addr, sizeof addr) != (int)sizeof sbuf) { w->fails++; break; }
        if (r == SOCKET_ERROR) {
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            if (!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 5000) ||
                pov != &ov || key != (ULONG_PTR)(w->idx + 1) || bytes != sizeof rbuf) {
                w->fails++; break;
            }
        }
        if (rbuf[0] != (DWORD)w->idx || rbuf[1] != (DWORD)i) { w->fails++; break; }
    }
    CloseHandle(iocp);
    closesocket(rx);
    closesocket(tx);
    return 0;
}

typedef struct {
    SOCKET rx;
    SOCKET tx;
    struct sockaddr_in addr;
    HANDLE iocp;
    HANDLE posted_ev;
    DWORD done_ms;
    ULONGLONG t0;
    int ok;
} BlockWorker;

static DWORD WINAPI scale_block_worker(void *arg)
{
    BlockWorker *w = (BlockWorker *)arg;
    char rbuf[32];
    WSABUF wb = { sizeof rbuf, rbuf };
    DWORD flags = 0, got = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    int r = WSARecv(w->rx, &wb, 1, &got, &flags, &ov, NULL);
    SetEvent(w->posted_ev);
    if (r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
        w->ok = GetQueuedCompletionStatus(w->iocp, &bytes, &key, &pov, 5000) && pov == &ov && bytes == 4;
    } else {
        w->ok = (r == 0 && got == 4);
    }
    w->done_ms = (DWORD)(GetTickCount64() - w->t0);
    return 0;
}

static DWORD WINAPI scale_exit_issuer(void *arg)
{
    SOCKET s = *(SOCKET *)arg;
    char *buf = (char *)malloc(64);
    OVERLAPPED *ov = (OVERLAPPED *)calloc(1, sizeof(OVERLAPPED));
    WSABUF wb = { 64, buf };
    DWORD flags = 0, got = 0;
    WSARecv(s, &wb, 1, &got, &flags, ov, NULL);
    /* Return immediately with pending overlapped op; thread exit must cancel & drain safely */
    return 0;
}

static void test_scale10(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 1. Deterministic head-of-line non-blocking test (requires TITANIA_TEST_HOOKS=1 & TT_TEST_WS2_DELAY_FIRST_MS=250):
     *    Socket 0 triggers a 250 ms reactor completion delay; sockets 1..7 on other shards MUST complete in < 150 ms. */
    {
        BlockWorker bw[8];
        HANDLE th[8];
        memset(bw, 0, sizeof bw);
        for (int i = 0; i < 8; i++) {
            bw[i].rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
            bw[i].tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            bw[i].addr.sin_family = AF_INET;
            bw[i].addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(bw[i].rx, (struct sockaddr *)&bw[i].addr, sizeof bw[i].addr);
            int alen = sizeof bw[i].addr;
            getsockname(bw[i].rx, (struct sockaddr *)&bw[i].addr, &alen);
            bw[i].iocp = CreateIoCompletionPort((HANDLE)bw[i].rx, NULL, (ULONG_PTR)(i + 1), 1);
            bw[i].posted_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        }
        ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 8; i++) {
            bw[i].t0 = t0;
            th[i] = CreateThread(NULL, 0, scale_block_worker, &bw[i], 0, NULL);
            WaitForSingleObject(bw[i].posted_ev, 2000);
        }
        /* Trigger socket 0 first so it claims the one-shot 250 ms test delay, then trigger sockets 1..7 */
        sendto(bw[0].tx, "blk0", 4, 0, (struct sockaddr *)&bw[0].addr, sizeof bw[0].addr);
        Sleep(15);
        for (int i = 1; i < 8; i++)
            sendto(bw[i].tx, "fast", 4, 0, (struct sockaddr *)&bw[i].addr, sizeof bw[i].addr);
        CHECK(WaitForMultipleObjects(8, th, TRUE, 5000) == WAIT_OBJECT_0, "block workers finished");
        int fast_count = 0;
        for (int i = 0; i < 8; i++) {
            CHECK(bw[i].ok, "block worker %d completed ok", i);
            if (i > 0 && bw[i].done_ms < 150) fast_count++;
            CloseHandle(th[i]);
            CloseHandle(bw[i].posted_ev);
            CloseHandle(bw[i].iocp);
            closesocket(bw[i].rx);
            closesocket(bw[i].tx);
        }
        /* With 4 shards, socket 0 delays at most 1 other socket on its shard; >= 5 of sockets 1..7 must finish fast */
        CHECK(bw[0].done_ms >= 200, "socket 0 observed hook delay (%lu ms)", bw[0].done_ms);
        CHECK(fast_count >= 5, "other shards completed without waiting on socket 0 (%d/7 fast, s0=%lu ms)", fast_count, bw[0].done_ms);
    }

    /* 2. 8 concurrent overlapped sockets + strict per-socket FIFO ordering */
    {
        ScaleWorker ws[8];
        HANDLE th[8];
        volatile LONG ready = 0;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(ws, 0, sizeof ws);
        for (int i = 0; i < 8; i++) {
            ws[i].idx = i; ws[i].iters = 250; ws[i].start_ev = ev; ws[i].ready = &ready;
            th[i] = CreateThread(NULL, 0, scale_fifo_worker, &ws[i], 0, NULL);
        }
        while (ready < 8) Sleep(1);
        SetEvent(ev);
        CHECK(WaitForMultipleObjects(8, th, TRUE, 5000) == WAIT_OBJECT_0, "8 concurrent fifo workers");
        for (int i = 0; i < 8; i++) {
            CHECK(ws[i].fails == 0, "worker %d fifo fails=%d", i, ws[i].fails);
            CloseHandle(th[i]);
        }
        CloseHandle(ev);
    }

    /* 3. CancelIoEx, closesocket, and thread-exit cancel races (immediate free after cancel/close) */
    {
        for (int round = 0; round < 32; round++) {
            SOCKET rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
            SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof addr);
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(rx, (struct sockaddr *)&addr, sizeof addr);
            int alen = sizeof addr;
            getsockname(rx, (struct sockaddr *)&addr, &alen);
            OVERLAPPED *ov = (OVERLAPPED *)calloc(1, sizeof(OVERLAPPED));
            char *buf = (char *)malloc(64);
            ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            WSABUF wb = { 64, buf };
            DWORD flags = 0, got = 0;
            int r = WSARecv(rx, &wb, 1, &got, &flags, ov, NULL);
            if (r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
                if (round & 1) sendto(tx, "race", 4, 0, (struct sockaddr *)&addr, sizeof addr);
                if (round % 3 == 0) CancelIoEx((HANDLE)rx, ov);
                else closesocket(rx), rx = INVALID_SOCKET;
            }
            CloseHandle(ov->hEvent);
            free(ov);
            free(buf);
            if (rx != INVALID_SOCKET) closesocket(rx);
            closesocket(tx);
        }
        /* Thread-exit cancel on live socket */
        SOCKET rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof addr);
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(rx, (struct sockaddr *)&addr, sizeof addr);
        HANDLE th = CreateThread(NULL, 0, scale_exit_issuer, &rx, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "thread exit cancel finished");
        CloseHandle(th);
        closesocket(rx);
    }

    /* 4. IOCTL_AFD_POLL completion with zero overlapped WSARecv/WSASend ops on that socket (must finish immediately & release finishing slot) */
    {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        pfn_NtOpenFile pOpen = (pfn_NtOpenFile)(void *)GetProcAddress(ntdll, "NtOpenFile");
        pfn_NtDeviceIoControlFile pIoctl = (pfn_NtDeviceIoControlFile)(void *)GetProcAddress(ntdll, "NtDeviceIoControlFile");
        CHECK(pOpen && pIoctl, "resolve NtOpenFile/NtDeviceIoControlFile");
        static const WCHAR afd_name[] = L"\\Device\\Afd\\Wepoll";
        NCS_UNICODE_STRING us = { (USHORT)(sizeof(afd_name) - 2), (USHORT)sizeof(afd_name), (WCHAR *)afd_name };
        NCS_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        NCS_IO_STATUS_BLOCK io;
        HANDLE afd = NULL;
        CHECK(pOpen && pOpen(&afd, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0) == 0 && afd, "open \\Device\\Afd\\Wepoll");
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (afd && ev) {
            for (int r = 0; r < 8; r++) {
                SOCKET rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
                SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                struct sockaddr_in addr;
                memset(&addr, 0, sizeof addr);
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                bind(rx, (struct sockaddr *)&addr, sizeof addr);
                int alen = sizeof addr;
                getsockname(rx, (struct sockaddr *)&addr, &alen);
                NCS_AFD_POLL_BUF in, out;
                memset(&in, 0, sizeof in);
                in.timeout = -50000000LL; /* 5s relative */
                in.count = 1;
                in.e[0].s = rx;
                in.e[0].flags = 1 /* POLL_READ */;
                memset(&out, 0, sizeof out);
                memset(&io, 0, sizeof io);
                ResetEvent(ev);
                NCS_NTSTATUS st = pIoctl(afd, ev, NULL, NULL, &io, 0x00012024u /* IOCTL_AFD_POLL */,
                                         &in, NCS_AFD_PSIZE(1), &out, NCS_AFD_PSIZE(1));
                CHECK(st == 0x00000103 /* STATUS_PENDING */, "AFD poll round %d pending (st=%#lx)", r, (unsigned long)st);
                sendto(tx, "poll", 4, 0, (struct sockaddr *)&addr, sizeof addr);
                CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && io.Status == 0 && out.count == 1 && (out.e[0].flags & 1),
                      "AFD poll round %d completed immediately (io=%#lx cnt=%lu fl=%d)", r, (unsigned long)io.Status, (unsigned long)out.count, out.e[0].flags);
                /* Closing rx exercises wait_finishing(); must not hang on leaked finishing slot */
                closesocket(rx);
                closesocket(tx);
            }
        }
        if (ev) CloseHandle(ev);
        if (afd) CloseHandle(afd);
    }

    WSACleanup();
}

/* ================================================================== CT-10 */

static PCCERT_CONTEXT make_test_cert(const WCHAR *cn, DWORD serial_byte)
{
    BYTE name[128];
    DWORD len = sizeof name;
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    WCHAR cont[64];
    wsprintfW(cont, L"tt_ncs_%lu_%lu", GetCurrentProcessId(), serial_byte);
    if (!CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name, &len, NULL)) return NULL;
    CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return NULL;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);
    CERT_NAME_BLOB subj = { len, name };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptReleaseContext(prov, 0);
    return cc;
}

static int count_store_certs(HCERTSTORE s)
{
    int n = 0;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(s, c)) != NULL) n++;
    return n;
}

static int file_cert_count(const WCHAR *path)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, path);
    if (!s) return -1;
    int n = count_store_certs(s);
    CertCloseStore(s, 0);
    return n;
}

static BOOL deny_write_dacl(const WCHAR *path)
{
    PSID sid = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_WORLD_SID_AUTHORITY;
    if (!AllocateAndInitializeSid(&nt, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    EXPLICIT_ACCESSW ea[2];
    memset(ea, 0, sizeof ea);
    ea[0].grfAccessPermissions = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
    ea[0].grfAccessMode = DENY_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.ptstrName = (LPWSTR)sid;
    ea[1].grfAccessPermissions = FILE_GENERIC_READ | READ_CONTROL | WRITE_DAC;
    ea[1].grfAccessMode = GRANT_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.ptstrName = (LPWSTR)sid;
    PACL acl = NULL;
    DWORD rc = SetEntriesInAclW(2, ea, NULL, &acl);
    BOOL ok = FALSE;
    if (rc == ERROR_SUCCESS && acl) {
        rc = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   NULL, NULL, acl, NULL);
        ok = (rc == ERROR_SUCCESS);
        LocalFree(acl);
    }
    FreeSid(sid);
    return ok;
}

static void restore_dacl(const WCHAR *path)
{
    SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL);
}

static void test_ct10(void)
{
    PCCERT_CONTEXT c1 = make_test_cert(L"CN=ct10-one", 1);
    PCCERT_CONTEXT c2 = make_test_cert(L"CN=ct10-two", 2);
    CHECK(c1 && c2, "ct10 certs created");
    if (!c1 || !c2) return;

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    char pathA[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    wsprintfW(dir + lstrlenW(dir), L"tt_ct10_%lu", GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "create ct10 dir");

    /* Seed a 1-cert file store */
    wsprintfW(path, L"%s\\store.sst", dir);
    WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, MAX_PATH, NULL, NULL);
    SetLastError(0x11111);
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path);
    CHECK(s != NULL && GetLastError() == 0, "open new COMMIT_ENABLE sets LastError=0");
    if (s) {
        SetLastError(0x22222);
        CHECK(CertAddCertificateContextToStore(s, c1, CERT_STORE_ADD_NEW, NULL) && GetLastError() == 0, "add cert LastError=0");
        SetLastError(0x33333);
        CHECK(CertControlStore(s, 0, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
              "add_then_COMMIT sets CRYPT_E_NOT_FOUND");
        SetLastError(0x44444);
        CHECK(CertControlStore(s, 0, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == 0x44444,
              "COMMIT_without_change keeps LastError");
        SetLastError(0x55555);
        CHECK(CertControlStore(s, CERT_STORE_CTRL_COMMIT_FORCE_FLAG, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
              "COMMIT_FORCE_without_change sets CRYPT_E_NOT_FOUND");
        SetLastError(0x66666);
        CHECK(CertCloseStore(s, 0) && GetLastError() == 0x66666, "CertCloseStore clean keeps LastError");
    }
    CHECK(file_cert_count(path) == 1, "seeded file has 1 cert");

    /* 1. Held by handle without FILE_SHARE_WRITE: COMMIT_ENABLE -> NULL / ERROR_SHARING_VIOLATION (32) */
    {
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "open holder without FILE_SHARE_WRITE");
        if (h != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            HCERTSTORE hs1 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path);
            CHECK(!hs1 && GetLastError() == ERROR_SHARING_VIOLATION, "held COMMIT_ENABLE W -> 32");
            SetLastError(0);
            HCERTSTORE hs2 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, path);
            CHECK(!hs2 && GetLastError() == ERROR_SHARING_VIOLATION, "held COMMIT_ENABLE|OPEN_EXISTING W -> 32");
            SetLastError(0);
            HCERTSTORE hs3 = CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, pathA);
            CHECK(!hs3 && GetLastError() == ERROR_SHARING_VIOLATION, "held COMMIT_ENABLE A -> 32");
            SetLastError(0);
            HCERTSTORE hs4 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_READONLY_FLAG, path);
            CHECK(!hs4 && GetLastError() == (DWORD)E_INVALIDARG, "held COMMIT_ENABLE|READONLY -> E_INVALIDARG");
            SetLastError(0);
            HCERTSTORE hs5 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_CREATE_NEW_FLAG, path);
            CHECK(!hs5 && GetLastError() == ERROR_FILE_EXISTS, "held COMMIT_ENABLE|CREATE_NEW -> 80");
            /* Without COMMIT_ENABLE: opens cleanly, COMMIT fails with 120 */
            SetLastError(0x77777);
            HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG, path);
            CHECK(ro != NULL && GetLastError() == 0, "held open_existing without COMMIT_ENABLE succeeds");
            if (ro) {
                CHECK(!CertControlStore(ro, 0, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "no-commit COMMIT -> 120");
                CHECK(!CertControlStore(ro, CERT_STORE_CTRL_COMMIT_CLEAR_FLAG, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "no-commit CLEAR -> 120");
                CertCloseStore(ro, 0);
            }
            CloseHandle(h);
        }
        CHECK(file_cert_count(path) == 1, "held file unchanged");
    }

    /* 2. Write denied by DACL: COMMIT_ENABLE -> NULL / ERROR_ACCESS_DENIED (5) */
    {
        WCHAR dacl_path[MAX_PATH];
        wsprintfW(dacl_path, L"%s\\dacl.sst", dir);
        CHECK(CopyFileW(path, dacl_path, FALSE), "copy dacl.sst");
        CHECK(deny_write_dacl(dacl_path), "set write-deny DACL");
        SetLastError(0);
        HCERTSTORE ds = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, dacl_path);
        CHECK(!ds && GetLastError() == ERROR_ACCESS_DENIED, "DACL deny write COMMIT_ENABLE -> 5");
        if (ds) CertCloseStore(ds, 0);
        HCERTSTORE dro = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG, dacl_path);
        CHECK(dro != NULL, "DACL deny write open_existing without COMMIT_ENABLE succeeds");
        if (dro) CertCloseStore(dro, 0);
        restore_dacl(dacl_path);
        DeleteFileW(dacl_path);
    }

    /* 3. COMMIT_CLEAR_FLAG discards dirty state without writing and keeps LastError; add_then_close keeps LastError */
    {
        s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, path);
        CHECK(s != NULL && GetLastError() == 0, "reopen store.sst");
        if (s) {
            CHECK(CertAddCertificateContextToStore(s, c2, CERT_STORE_ADD_NEW, NULL), "add c2");
            SetLastError(0x13579);
            CHECK(CertControlStore(s, CERT_STORE_CTRL_COMMIT_CLEAR_FLAG, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == 0x13579,
                  "COMMIT_CLEAR returns TRUE and keeps LastError");
            SetLastError(0x2468A);
            CHECK(CertCloseStore(s, 0) && GetLastError() == 0x2468A, "close after COMMIT_CLEAR keeps LastError");
        }
        CHECK(file_cert_count(path) == 1, "COMMIT_CLEAR prevented file write on close");

        /* Dirty close writes and keeps LastError */
        s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, path);
        CHECK(s != NULL, "reopen store.sst for dirty close");
        if (s) {
            CHECK(CertAddCertificateContextToStore(s, c2, CERT_STORE_ADD_NEW, NULL), "add c2 dirty");
            SetLastError(0x3579B);
            CHECK(CertCloseStore(s, 0) && GetLastError() == 0x3579B, "dirty close writes and keeps LastError");
        }
        CHECK(file_cert_count(path) == 2, "dirty close wrote 2nd cert");
    }

    /* 4. CERT_STORE_PROV_FILE (HANDLE) COMMIT_CLEAR & LastError parity */
    {
        WCHAR hpath[MAX_PATH];
        wsprintfW(hpath, L"%s\\handle.sst", dir);
        HANDLE hf = CreateFileW(hpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create handle.sst");
        if (hf != INVALID_HANDLE_VALUE) {
            HCERTSTORE hs = CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, hf);
            CHECK(hs != NULL, "open PROV_FILE");
            if (hs) {
                CHECK(CertAddCertificateContextToStore(hs, c1, CERT_STORE_ADD_NEW, NULL), "add c1 to PROV_FILE");
                SetLastError(0x468AC);
                CHECK(CertControlStore(hs, 0, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "PROV_FILE COMMIT sets CRYPT_E_NOT_FOUND");
                CHECK(CertAddCertificateContextToStore(hs, c2, CERT_STORE_ADD_NEW, NULL), "add c2 to PROV_FILE");
                SetLastError(0x579BD);
                CHECK(CertControlStore(hs, CERT_STORE_CTRL_COMMIT_CLEAR_FLAG, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == 0x579BD, "PROV_FILE COMMIT_CLEAR keeps LastError");
                CertCloseStore(hs, 0);
            }
            CloseHandle(hf);
            CHECK(file_cert_count(hpath) == 1, "PROV_FILE COMMIT_CLEAR did not write c2");
        }
        DeleteFileW(hpath);
    }

    DeleteFileW(path);
    RemoveDirectoryW(dir);
    CertFreeCertificateContext(c1);
    CertFreeCertificateContext(c2);
}

/* ================================================================== SP-2 */

typedef struct {
    CredHandle cc, sc;
    CtxtHandle c, s;
    SecPkgContext_StreamSizes sz;
} TlsPair;

static BOOL tls_connect(TlsPair *p, PCCERT_CONTEXT cert, BOOL finish_hs)
{
    memset(p, 0, sizeof *p);
    SCHANNEL_CRED cc; memset(&cc, 0, sizeof cc);
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    SCHANNEL_CRED sc; memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc.cCreds = 1;
    sc.paCred = &cert;
    TimeStamp ttl;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &p->cc, &ttl) != SEC_E_OK) return FALSE;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &p->sc, &ttl) != SEC_E_OK) return FALSE;

    BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0, attr = 0;
    BOOL hc = FALSE, hs = FALSE;
    SECURITY_STATUS cs = SEC_I_CONTINUE_NEEDED, ss = SEC_I_CONTINUE_NEEDED;
    int max_steps = finish_hs ? 12 : 1;
    for (int step = 0; step < max_steps && (cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED); step++) {
        if (cs == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            cs = InitializeSecurityContextW(&p->cc, hc ? &p->c : NULL, (WCHAR *)L"sp2.test",
                                            ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION, 0, SECURITY_NATIVE_DREP,
                                            hc ? &di : NULL, 0, &p->c, &dn, &attr, &ttl);
            if (FAILED(cs)) return FALSE;
            hc = TRUE;
            al = out.cbBuffer;
        }
        if (ss == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, a }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            ss = AcceptSecurityContext(&p->sc, hs ? &p->s : NULL, &di, ASC_REQ_STREAM, SECURITY_NATIVE_DREP,
                                       &p->s, &dn, &attr, &ttl);
            if (FAILED(ss)) return FALSE;
            hs = TRUE;
            bl = out.cbBuffer;
        }
    }
    if (finish_hs) {
        if (cs != SEC_E_OK || ss != SEC_E_OK) return FALSE;
        if (QueryContextAttributesW(&p->c, SECPKG_ATTR_STREAM_SIZES, &p->sz) != SEC_E_OK) return FALSE;
    }
    return TRUE;
}

static void tls_drop(TlsPair *p)
{
    DeleteSecurityContext(&p->c);
    DeleteSecurityContext(&p->s);
    FreeCredentialsHandle(&p->cc);
    FreeCredentialsHandle(&p->sc);
}

static BOOL ntlm_connect(CredHandle *cc, CredHandle *sc, CtxtHandle *c, CtxtHandle *s, BOOL finish_hs)
{
    TimeStamp ttl;
    SEC_WINNT_AUTH_IDENTITY_W id = { (USHORT *)L"sp2user", 7, (USHORT *)L"WORKGROUP", 9, (USHORT *)L"sp2pass", 7, SEC_WINNT_AUTH_IDENTITY_UNICODE };
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &id, NULL, NULL, cc, &ttl) != SEC_E_OK) return FALSE;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, sc, &ttl) != SEC_E_OK) return FALSE;
    BYTE a[4096], b[4096];
    ULONG al = 0, bl = 0, attr = 0;
    BOOL hc = FALSE, hs = FALSE;
    SECURITY_STATUS cs = SEC_I_CONTINUE_NEEDED, ss = SEC_I_CONTINUE_NEEDED;
    int max_steps = finish_hs ? 6 : 1;
    for (int step = 0; step < max_steps && (cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED); step++) {
        if (cs == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in = { bl, SECBUFFER_TOKEN, b }, out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 1, &in }, dn = { SECBUFFER_VERSION, 1, &out };
            cs = InitializeSecurityContextW(cc, hc ? c : NULL, NULL, ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY,
                                            0, SECURITY_NATIVE_DREP, hc ? &di : NULL, 0, c, &dn, &attr, &ttl);
            if (FAILED(cs)) return FALSE;
            hc = TRUE; al = out.cbBuffer;
        }
        if (ss == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in = { al, SECBUFFER_TOKEN, a }, out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 1, &in }, dn = { SECBUFFER_VERSION, 1, &out };
            ss = AcceptSecurityContext(sc, hs ? s : NULL, &di, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY,
                                       SECURITY_NATIVE_DREP, s, &dn, &attr, &ttl);
            if (FAILED(ss)) return FALSE;
            hs = TRUE; bl = out.cbBuffer;
        }
    }
    return finish_hs ? (cs == SEC_E_OK && ss == SEC_E_OK) : (hc && hs);
}

static void test_sp2(void)
{
    PCCERT_CONTEXT cert = make_test_cert(L"CN=sp2.test", 10);
    CHECK(cert != NULL, "sp2 cert created");
    if (!cert) return;

    /* 1. QueryContextAttributesW/A & DecryptMessage on UNFINISHED TLS 1.2 context (q1440.attr.*, q1440.order.*) */
    {
        TlsPair u;
        CHECK(tls_connect(&u, cert, FALSE), "unfinished TLS pair");
        BYTE buf[300];
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_PACKAGE_INFO, buf) == SEC_E_OK, "unfinished client PACKAGE_INFO");
        FreeContextBuffer(*(void **)buf);
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_NEGOTIATION_INFO, buf) == SEC_E_OK, "unfinished client NEGOTIATION_INFO");
        FreeContextBuffer(*(void **)buf);
        CHECK(QueryContextAttributesW(&u.s, SECPKG_ATTR_NEGOTIATION_INFO, buf) == SEC_E_OK, "unfinished server NEGOTIATION_INFO");
        FreeContextBuffer(*(void **)buf);
        CHECK(QueryContextAttributesW(&u.c, 0x22, buf) == SEC_E_INTERNAL_ERROR, "unfinished client attr 0x22 -> 80090304");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_SIZES, buf) == SEC_E_INVALID_HANDLE, "unfinished client SIZES -> 80090301");
        CHECK(QueryContextAttributesW(&u.s, SECPKG_ATTR_SIZES, buf) == SEC_E_INVALID_HANDLE, "unfinished server SIZES -> 80090301");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_APPLICATION_PROTOCOL, buf) == SEC_E_INVALID_HANDLE, "unfinished APP_PROTO -> 80090301");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_NAMES, buf) == SEC_E_INVALID_HANDLE, "unfinished NAMES -> 80090301");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_LIFESPAN, buf) == SEC_E_INVALID_HANDLE, "unfinished LIFESPAN -> 80090301");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_PROTO_INFO, buf) == SEC_E_INVALID_HANDLE, "unfinished PROTO_INFO -> 80090301");
        CHECK(QueryContextAttributesW(&u.c, SECPKG_ATTR_NEGOTIATED_TLS_EXTENSIONS, buf) == SEC_E_INVALID_HANDLE, "unfinished TLS_EXT -> 80090301");
        /* Unfinished DecryptMessage (valid or NULL descriptor) -> 80090301 */
        BYTE dummy[32] = { 0x17, 0x03, 0x03, 0x00, 0x10 };
        SecBuffer db[4] = { { 21, SECBUFFER_DATA, dummy }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
        CHECK(DecryptMessage(&u.c, &dd, 0, NULL) == SEC_E_INVALID_HANDLE, "unfinished TLS DecryptMessage -> 80090301");
        CHECK(DecryptMessage(&u.c, NULL, 0, NULL) == SEC_E_INVALID_HANDLE, "unfinished TLS DecryptMessage NULL -> 80090301");
        CHECK(EncryptMessage(&u.c, 0, NULL, 0) == SEC_E_INVALID_HANDLE, "unfinished TLS EncryptMessage NULL -> 80090301");
        tls_drop(&u);
    }

    /* 2. QueryContextAttributesW/A on FINISHED TLS 1.2 client & server (q1440.attr.*) */
    {
        TlsPair t;
        CHECK(tls_connect(&t, cert, TRUE), "finished TLS pair");
        SecPkgContext_NamesW nw = { NULL };
        SecPkgContext_NamesA na = { NULL };
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_NAMES, &nw) == SEC_E_OK && nw.sUserName && wcsstr(nw.sUserName, L"sp2.test"),
              "finished client NAMES W");
        if (nw.sUserName) FreeContextBuffer(nw.sUserName);
        CHECK(QueryContextAttributesA(&t.c, SECPKG_ATTR_NAMES, &na) == SEC_E_OK && na.sUserName && strstr(na.sUserName, "sp2.test"),
              "finished client NAMES A");
        if (na.sUserName) FreeContextBuffer(na.sUserName);
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_NAMES, &nw) == SEC_E_UNSUPPORTED_FUNCTION, "finished server NAMES -> 80090302");

        SecPkgContext_Lifespan ls;
        memset(&ls, 0, sizeof ls);
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_LIFESPAN, &ls) == SEC_E_OK && ls.tsExpiry.QuadPart > ls.tsStart.QuadPart, "finished client LIFESPAN");
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_LIFESPAN, &ls) == SEC_E_OK, "finished server LIFESPAN");

        SecPkgContext_AuthorityW aw = { NULL };
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_AUTHORITY, &aw) == SEC_E_OK && aw.sAuthorityName && aw.sAuthorityName[0] != 0, "finished client AUTHORITY W");
        if (aw.sAuthorityName) FreeContextBuffer(aw.sAuthorityName);
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_AUTHORITY, &aw) == SEC_E_UNSUPPORTED_FUNCTION, "finished server AUTHORITY -> 80090302");

        SecPkgContext_ProtoInfoW pi = { NULL, 0, 0 };
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_PROTO_INFO, &pi) == SEC_E_OK && pi.sProtocolName && pi.majorVersion == 3 && pi.minorVersion == 3,
              "finished client PROTO_INFO");
        if (pi.sProtocolName) FreeContextBuffer(pi.sProtocolName);
        pi.sProtocolName = NULL;
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_PROTO_INFO, &pi) == SEC_E_OK && pi.sProtocolName, "finished server PROTO_INFO");
        if (pi.sProtocolName) FreeContextBuffer(pi.sProtocolName);

        HANDLE tok = NULL;
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_ACCESS_TOKEN, &tok) == SEC_E_NO_IMPERSONATION, "finished client ACCESS_TOKEN -> 8009030B");
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_ACCESS_TOKEN, &tok) == SEC_E_NO_IMPERSONATION, "finished server ACCESS_TOKEN -> 8009030B");
        BYTE dummy[32];
        CHECK(QueryContextAttributesW(&t.c, 0x22, dummy) == SEC_E_INTERNAL_ERROR, "finished client 0x22 -> 80090304");
        CHECK(QueryContextAttributesW(&t.s, 0x22, dummy) == SEC_E_INTERNAL_ERROR, "finished server 0x22 -> 80090304");
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_NEGOTIATION_INFO, dummy) == SEC_E_UNSUPPORTED_FUNCTION, "finished client 0x0c -> 80090302");

        typedef struct { ULONG ExtensionsCount; USHORT *Extensions; } T_NegTlsExt;
        T_NegTlsExt ext = { 99, (USHORT *)(ULONG_PTR)1 };
        CHECK(QueryContextAttributesW(&t.c, SECPKG_ATTR_NEGOTIATED_TLS_EXTENSIONS, &ext) == SEC_E_OK, "finished client 0x24");
        if (ext.Extensions) FreeContextBuffer(ext.Extensions);
        ext.Extensions = NULL;
        CHECK(QueryContextAttributesW(&t.s, SECPKG_ATTR_NEGOTIATED_TLS_EXTENSIONS, &ext) == SEC_E_OK, "finished server 0x24");
        if (ext.Extensions) FreeContextBuffer(ext.Extensions);

        /* 3. EncryptMessage header/trailer size checks (q1440.enc.* & q1440.order.EncryptMessage) & 16385-byte check */
        {
            BYTE hdr[64], dat[16400], trl[128];
            memset(dat, 'A', sizeof dat);
            /* Mismatched header (any != cbHeader) or short trailer (< cbTrailer) -> 80090329 */
            ULONG bad_h[] = { 64, t.sz.cbHeader + 1, t.sz.cbHeader - 1, 0, t.sz.cbHeader, t.sz.cbHeader };
            ULONG bad_t[] = { 64, t.sz.cbTrailer + 1, t.sz.cbTrailer - 1, 0, t.sz.cbTrailer - 1, 0 };
            for (int k = 0; k < 6; k++) {
                SecBuffer eb[4] = {
                    { bad_h[k], SECBUFFER_STREAM_HEADER, hdr },
                    { 16, SECBUFFER_DATA, dat },
                    { bad_t[k], SECBUFFER_STREAM_TRAILER, trl },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                CHECK(EncryptMessage(&t.c, 0, &ed, 0) == (SECURITY_STATUS)0x80090329 /* SEC_E_ENCRYPT_FAILURE */,
                      "EncryptMessage bad hdr/trl case %d -> 80090329", k);
                CHECK(eb[0].cbBuffer == bad_h[k] && eb[2].cbBuffer == bad_t[k], "EncryptMessage bad sizes leave buffers unchanged");
            }
            /* > 16384 bytes -> SEC_E_ENCRYPT_FAILURE (0x80090329) */
            SecBuffer bigb[4] = {
                { t.sz.cbHeader, SECBUFFER_STREAM_HEADER, hdr },
                { 16385, SECBUFFER_DATA, dat },
                { t.sz.cbTrailer, SECBUFFER_STREAM_TRAILER, trl },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc bigd = { SECBUFFER_VERSION, 4, bigb };
            CHECK(EncryptMessage(&t.c, 0, &bigd, 0) == (SECURITY_STATUS)0x80090329, "EncryptMessage 16385 -> 80090329");

            /* Exact header + larger trailer (100 > cbTrailer) succeeds and shrinks trailer to cbTrailer (q1440.order.EncryptMessage) */
            {
                BYTE bigrec[256];
                memcpy(bigrec + t.sz.cbHeader, "bigtrl-sp2", 10);
                SecBuffer eb[4] = {
                    { t.sz.cbHeader, SECBUFFER_STREAM_HEADER, bigrec },
                    { 10, SECBUFFER_DATA, bigrec + t.sz.cbHeader },
                    { 100, SECBUFFER_STREAM_TRAILER, bigrec + t.sz.cbHeader + 10 },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                CHECK(EncryptMessage(&t.c, 0, &ed, 0) == SEC_E_OK && eb[0].cbBuffer == t.sz.cbHeader && eb[2].cbBuffer == t.sz.cbTrailer,
                      "EncryptMessage exact hdr + larger trl=100 shrinks trl to %lu (got %lu)", t.sz.cbTrailer, eb[2].cbBuffer);
                ULONG blen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
                SecBuffer db[4] = { { blen, SECBUFFER_DATA, bigrec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
                SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                CHECK(DecryptMessage(&t.s, &dd, 0, NULL) == SEC_E_OK && db[1].cbBuffer == 10 && !memcmp(db[1].pvBuffer, "bigtrl-sp2", 10),
                      "EncryptMessage larger trl record decrypts cleanly");
            }

            /* Connection still works after refused bad-size EncryptMessage + verify SCN-3 incomplete record */
            BYTE rec[256];
            memcpy(rec + t.sz.cbHeader, "hello-sp2", 9);
            SecBuffer eb[4] = {
                { t.sz.cbHeader, SECBUFFER_STREAM_HEADER, rec },
                { 9, SECBUFFER_DATA, rec + t.sz.cbHeader },
                { t.sz.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + t.sz.cbHeader + 9 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            CHECK(EncryptMessage(&t.c, 0, &ed, 0) == SEC_E_OK, "EncryptMessage exact sizes ok after bad sizes");
            ULONG rlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
            /* SCN-3: truncated record marks BOTH b[0] and b[1] as SECBUFFER_MISSING */
            SecBuffer inc[4] = { { rlen - 5, SECBUFFER_DATA, rec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc incd = { SECBUFFER_VERSION, 4, inc };
            CHECK(DecryptMessage(&t.s, &incd, 0, NULL) == SEC_E_INCOMPLETE_MESSAGE &&
                  inc[0].BufferType == SECBUFFER_MISSING && inc[0].cbBuffer == 5 &&
                  inc[1].BufferType == SECBUFFER_MISSING && inc[1].cbBuffer == 5,
                  "SCN-3 incomplete record marks both b[0] (%lu:%lu) and b[1] (%lu:%lu)",
                  inc[0].BufferType, inc[0].cbBuffer, inc[1].BufferType, inc[1].cbBuffer);
            /* Full record decrypts cleanly */
            SecBuffer okb[4] = { { rlen, SECBUFFER_DATA, rec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc okd = { SECBUFFER_VERSION, 4, okb };
            CHECK(DecryptMessage(&t.s, &okd, 0, NULL) == SEC_E_OK && okb[1].cbBuffer == 9 && !memcmp(okb[1].pvBuffer, "hello-sp2", 9),
                  "full record decrypts cleanly after incomplete");
        }

        /* 4. ApplyControlToken with NULL descriptor: valid/deleted/cred handle -> 80090304, invented -> 80090301 */
        {
            CtxtHandle inv1 = { 0, 0 }, inv2 = { ~(ULONG_PTR)0, ~(ULONG_PTR)0 }, inv3 = { 0x1234, 0x5678 };
            CHECK(ApplyControlToken(&inv1, NULL) == SEC_E_INVALID_HANDLE, "ApplyControlToken {0,0} NULL -> 80090301");
            CHECK(ApplyControlToken(&inv2, NULL) == SEC_E_INVALID_HANDLE, "ApplyControlToken {-1,-1} NULL -> 80090301");
            CHECK(ApplyControlToken(&inv3, NULL) == SEC_E_INVALID_HANDLE, "ApplyControlToken {x,x} NULL -> 80090301");
            CHECK(ApplyControlToken(&t.c, NULL) == SEC_E_INTERNAL_ERROR, "ApplyControlToken valid ctx NULL -> 80090304");
            CHECK(ApplyControlToken(&t.cc, NULL) == SEC_E_INTERNAL_ERROR, "ApplyControlToken cred handle NULL -> 80090304");
        }

        /* 5. NCJ-2: EncryptMessage after own/peer close_notify -> SEC_E_CONTEXT_EXPIRED (0x80090317) */
        {
            DWORD type = SCHANNEL_SHUTDOWN;
            SecBuffer tk = { sizeof type, SECBUFFER_TOKEN, &type };
            SecBufferDesc td = { SECBUFFER_VERSION, 1, &tk };
            CHECK(ApplyControlToken(&t.c, &td) == SEC_E_OK, "ApplyControlToken SHUTDOWN client");
            BYTE outb[512];
            SecBuffer ob = { sizeof outb, SECBUFFER_TOKEN, outb };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            ULONG attr = 0; TimeStamp ttl;
            CHECK(InitializeSecurityContextW(&t.cc, &t.c, (WCHAR *)L"sp2.test", ISC_REQ_STREAM, 0, SECURITY_NATIVE_DREP, NULL, 0, NULL, &od, &attr, &ttl) == SEC_E_OK && ob.cbBuffer == 31,
                  "client close_notify token");
            BYTE rec[128];
            SecBuffer eb[4] = { { t.sz.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { 4, SECBUFFER_DATA, rec + t.sz.cbHeader },
                                { t.sz.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + t.sz.cbHeader + 4 }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            CHECK(EncryptMessage(&t.c, 0, &ed, 0) == SEC_E_CONTEXT_EXPIRED, "NCJ-2 client EncryptMessage after own close_notify -> 80090317");
            SecBuffer db[4] = { { ob.cbBuffer, SECBUFFER_DATA, outb }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            CHECK(DecryptMessage(&t.s, &dd, 0, NULL) == SEC_I_CONTEXT_EXPIRED, "server DecryptMessage sees close_notify");
            CHECK(EncryptMessage(&t.s, 0, &ed, 0) == SEC_E_CONTEXT_EXPIRED, "NCJ-2 server EncryptMessage after peer close_notify -> 80090317");
        }
        /* Deleted context with ApplyControlToken(..., NULL) -> 80090304 */
        CtxtHandle del_copy = t.c;
        tls_drop(&t);
        CHECK(ApplyControlToken(&del_copy, NULL) == SEC_E_INTERNAL_ERROR, "ApplyControlToken deleted ctx NULL -> 80090304");
    }

    /* 6. SCN-4 (q1440.late.*): close_notify credential validation for client & server */
    {
        for (int who = 0; who < 2; who++) {
            /* Test NULL cred, {0,0} cred, freed cred, and other cred */
            for (int mode = 0; mode < 4; mode++) {
                TlsPair t;
                CHECK(tls_connect(&t, cert, TRUE), "late pair who=%d mode=%d", who, mode);
                CredHandle other_cred;
                memset(&other_cred, 0, sizeof other_cred);
                TimeStamp ttl;
                SCHANNEL_CRED sc2; memset(&sc2, 0, sizeof sc2);
                sc2.dwVersion = SCHANNEL_CRED_VERSION;
                sc2.grbitEnabledProtocols = who ? SP_PROT_TLS1_2_SERVER : SP_PROT_TLS1_2_CLIENT;
                if (who) { sc2.cCreds = 1; sc2.paCred = &cert; }
                else sc2.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
                CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, who ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND,
                                                NULL, &sc2, NULL, NULL, &other_cred, &ttl) == SEC_E_OK, "other cred");
                DWORD type = SCHANNEL_SHUTDOWN;
                SecBuffer tk = { sizeof type, SECBUFFER_TOKEN, &type };
                SecBufferDesc td = { SECBUFFER_VERSION, 1, &tk };
                CHECK(ApplyControlToken(who ? &t.s : &t.c, &td) == SEC_E_OK, "late ApplyControlToken");
                CredHandle zero_cred = { 0, 0 };
                CredHandle freed_cred = who ? t.sc : t.cc;
                if (mode == 2) FreeCredentialsHandle(who ? &t.sc : &t.cc);
                CredHandle *use_cred = mode == 0 ? NULL : mode == 1 ? &zero_cred : mode == 2 ? &freed_cred : &other_cred;
                BYTE outb[512];
                SecBuffer ob = { sizeof outb, SECBUFFER_TOKEN, outb };
                SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                ULONG attr = 0;
                SECURITY_STATUS st = who
                    ? AcceptSecurityContext(use_cred, &t.s, NULL, ASC_REQ_STREAM, SECURITY_NATIVE_DREP, NULL, &od, &attr, &ttl)
                    : InitializeSecurityContextW(use_cred, &t.c, (WCHAR *)L"sp2.test", ISC_REQ_STREAM, 0, SECURITY_NATIVE_DREP, NULL, 0, NULL, &od, &attr, &ttl);
                if (who == 0 && mode == 3) {
                    CHECK(st == SEC_E_OK && ob.cbBuffer == 31, "late client other_cred -> OK 31B (got %#lx %lu)", (unsigned long)st, ob.cbBuffer);
                } else {
                    CHECK(st == SEC_E_INVALID_HANDLE && ob.cbBuffer == 0,
                          "late who=%d mode=%d -> 80090301 0B (got %#lx %lu)", who, mode, (unsigned long)st, ob.cbBuffer);
                }
                FreeCredentialsHandle(&other_cred);
                DeleteSecurityContext(&t.c);
                DeleteSecurityContext(&t.s);
                if (!(who == 0 && mode == 2)) FreeCredentialsHandle(&t.cc);
                if (!(who == 1 && mode == 2)) FreeCredentialsHandle(&t.sc);
            }
        }
    }

    /* 7. AcquireCredentialsHandle identities (q1440.ident.*) + WDigest */
    {
        CredHandle ch; TimeStamp ttl;
        SEC_WINNT_AUTH_IDENTITY_W id_zero; memset(&id_zero, 0, sizeof id_zero);
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &id_zero, NULL, NULL, &ch, &ttl) == SEC_E_UNKNOWN_CREDENTIALS,
              "Schannel auth_id -> 8009030D");
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &id_zero, NULL, NULL, &ch, &ttl) == SEC_E_INVALID_TOKEN,
              "NTLM all_zero -> 80090308");
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"Negotiate", SECPKG_CRED_OUTBOUND, NULL, &id_zero, NULL, NULL, &ch, &ttl) == SEC_E_NO_CREDENTIALS,
              "Negotiate all_zero -> 8009030E");
        /* user_pointer_length_0 -> empty name in SECPKG_CRED_ATTR_NAMES */
        WCHAR empty_u[] = L"";
        SEC_WINNT_AUTH_IDENTITY_W id_empty = { (USHORT *)empty_u, 0, NULL, 0, NULL, 0, SEC_WINNT_AUTH_IDENTITY_UNICODE };
        for (int pkg = 0; pkg < 2; pkg++) {
            const WCHAR *pn = pkg ? L"Negotiate" : L"NTLM";
            CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)pn, SECPKG_CRED_OUTBOUND, NULL, &id_empty, NULL, NULL, &ch, &ttl) == SEC_E_OK,
                  "%ls user_pointer_length_0 ok", pn);
            SecPkgCredentials_NamesW cn = { NULL };
            CHECK(QueryCredentialsAttributesW(&ch, SECPKG_CRED_ATTR_NAMES, &cn) == SEC_E_OK && cn.sUserName && cn.sUserName[0] == 0,
                  "%ls user_pointer_length_0 name is empty", pn);
            if (cn.sUserName) FreeContextBuffer(cn.sUserName);
            FreeCredentialsHandle(&ch);
        }
        /* WDigest OUTBOUND vs INBOUND (q1440.ident.WDigest.*) */
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"WDigest", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ch, &ttl) == SEC_E_NO_CREDENTIALS,
              "WDigest OUTBOUND none -> 8009030E");
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"WDigest", SECPKG_CRED_OUTBOUND, NULL, &id_zero, NULL, NULL, &ch, &ttl) == SEC_E_INVALID_TOKEN,
              "WDigest OUTBOUND all_zero -> 80090308");
        SEC_WINNT_AUTH_IDENTITY_W id_flag = { NULL, 0, NULL, 0, NULL, 0, SEC_WINNT_AUTH_IDENTITY_UNICODE };
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"WDigest", SECPKG_CRED_OUTBOUND, NULL, &id_flag, NULL, NULL, &ch, &ttl) == SEC_E_OK,
              "WDigest OUTBOUND UNICODE flag -> OK");
        SecPkgCredentials_NamesW wcn = { NULL };
        CHECK(QueryCredentialsAttributesW(&ch, SECPKG_CRED_ATTR_NAMES, &wcn) == SEC_E_OK && wcn.sUserName && wcn.sUserName[0] == 0,
              "WDigest OUTBOUND empty name");
        if (wcn.sUserName) FreeContextBuffer(wcn.sUserName);
        FreeCredentialsHandle(&ch);
        /* WDigest INBOUND: none, all_zero, user_only all return SEC_E_OK with empty NAMES */
        WCHAR wuser[] = L"alice";
        SEC_WINNT_AUTH_IDENTITY_W id_user = { (USHORT *)wuser, 5, NULL, 0, NULL, 0, SEC_WINNT_AUTH_IDENTITY_UNICODE };
        void *wdig_in_auths[3] = { NULL, &id_zero, &id_user };
        for (int k = 0; k < 3; k++) {
            CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"WDigest", SECPKG_CRED_INBOUND, NULL, wdig_in_auths[k], NULL, NULL, &ch, &ttl) == SEC_E_OK,
                  "WDigest INBOUND case %d -> OK", k);
            wcn.sUserName = NULL;
            CHECK(QueryCredentialsAttributesW(&ch, SECPKG_CRED_ATTR_NAMES, &wcn) == SEC_E_OK && wcn.sUserName && wcn.sUserName[0] == 0,
                  "WDigest INBOUND case %d empty name", k);
            if (wcn.sUserName) FreeContextBuffer(wcn.sUserName);
            FreeCredentialsHandle(&ch);
        }
    }

    /* 8. Unfinished & finished NTLM context order & NULL descriptor parity (q1440.order.*) */
    {
        CredHandle cc, sc; CtxtHandle c, s;
        CHECK(ntlm_connect(&cc, &sc, &c, &s, FALSE), "unfinished NTLM pair");
        CHECK(EncryptMessage(&c, 0, NULL, 0) == SEC_E_INVALID_HANDLE, "unfinished NTLM EncryptMessage NULL -> 80090301");
        CHECK(DecryptMessage(&c, NULL, 0, NULL) == SEC_E_INVALID_HANDLE, "unfinished NTLM DecryptMessage NULL -> 80090301");
        CHECK(MakeSignature(&c, 0, NULL, 0) == SEC_E_INVALID_HANDLE, "unfinished NTLM MakeSignature NULL -> 80090301");
        CHECK(VerifySignature(&c, NULL, 0, NULL) == SEC_E_INVALID_HANDLE, "unfinished NTLM VerifySignature NULL -> 80090301");
        CHECK(ImpersonateSecurityContext(&c) == SEC_E_INVALID_HANDLE, "unfinished NTLM Impersonate -> 80090301");
        DeleteSecurityContext(&c); DeleteSecurityContext(&s);
        FreeCredentialsHandle(&cc); FreeCredentialsHandle(&sc);

        CHECK(ntlm_connect(&cc, &sc, &c, &s, TRUE), "finished NTLM pair");
        CHECK(RAISES_AV(EncryptMessage(&c, 0, NULL, 0)), "finished NTLM EncryptMessage NULL raises AV");
        CHECK(RAISES_AV(DecryptMessage(&c, NULL, 0, NULL)), "finished NTLM DecryptMessage NULL raises AV");
        CHECK(RAISES_AV(MakeSignature(&c, 0, NULL, 0)), "finished NTLM MakeSignature NULL raises AV");
        CHECK(RAISES_AV(VerifySignature(&c, NULL, 0, NULL)), "finished NTLM VerifySignature NULL raises AV");
        DeleteSecurityContext(&c); DeleteSecurityContext(&s);
        FreeCredentialsHandle(&cc); FreeCredentialsHandle(&sc);
    }

    CertFreeCertificateContext(cert);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "all") || !strcmp(mode, "scale10")) test_scale10();
    if (!strcmp(mode, "all") || !strcmp(mode, "ct10")) test_ct10();
    if (!strcmp(mode, "all") || !strcmp(mode, "sp2")) test_sp2();
    if (g_fail) {
        printf("TEST_NET_CRYPTO_SSPI_1440 %s FAILED (%d)\n", mode, g_fail);
        return 1;
    }
    printf("TEST_NET_CRYPTO_SSPI_1440 OK\n");
    return 0;
}
