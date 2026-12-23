/* Wave 950: Audit #2 P0 unprobed guest pointer & overflow hardening (Winsock, Security SD/ACL, CryptoAPI). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

static BYTE *alloc_guarded_pages(BYTE **ro_page_out, BYTE **na_page_out)
{
    /* 3 contiguous 4K pages: [0]=RW, [1]=NOACCESS, [2]=RO */
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_NOACCESS, &old)) return NULL;
    if (!VirtualProtect(base + 2 * 4096, 4096, PAGE_READONLY, &old)) return NULL;
    *na_page_out = base + 4096;
    *ro_page_out = base + 2 * 4096;
    return base;
}

static void test_winsock(BYTE *rw, BYTE *ro, BYTE *na)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET srv = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET cli = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(srv != INVALID_SOCKET && cli != INVALID_SOCKET, "UDP sockets");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int salen = sizeof sa;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &salen) == 0, "getsockname");
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect");

    DWORD sent = 0, recvd = 0, flags = 0;
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = WSACreateEvent();
    char payload[16] = "hello";
    WSABUF good_buf = { 5, payload };
    WSABUF *bad_ptr = (WSABUF *)(uintptr_t)0x1000;

    /* 1. WSASend / WSASendTo with bad lpBuffers (unmapped, NOACCESS, straddling >1024B past cap, overflow n) */
    CHECK(WSASend(cli, bad_ptr, 1, &sent, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend sync bad_ptr");
    CHECK(WSASend(cli, bad_ptr, 1, &sent, 0, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend ov bad_ptr");
    CHECK(WSASend(cli, (WSABUF *)na, 1, &sent, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend sync NOACCESS");
    CHECK(WSASend(cli, (WSABUF *)na, 1, &sent, 0, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend ov NOACCESS");

    /* 200 WSABUFs = 3200B (x64) / 1600B (x86), placed so first >1024B are readable and tail hits PAGE_NOACCESS */
    WSABUF *straddle = (WSABUF *)(na - 1500);
    for (int i = 0; i < (int)(1500 / sizeof(WSABUF)); i++) { straddle[i].buf = payload; straddle[i].len = 1; }
    CHECK(WSASend(cli, straddle, 200, &sent, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend sync straddle >1024B");
    CHECK(WSASend(cli, straddle, 200, &sent, 0, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend ov straddle >1024B");

    /* 32-bit n*sizeof(WSABUF) overflow candidate (0x20000001 * 8 == 8 mod 2^32): WSAEINVAL (Win11 26100, wave_950:66/67) */
    CHECK(WSASend(cli, &good_buf, 0x20000001u, &sent, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSASend sync ovf n");
    CHECK(WSASend(cli, &good_buf, 0x20000001u, &sent, 0, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSASend ov ovf n");

    /* Read-only lpNumberOfBytesSent on sync & overlapped */
    CHECK(WSASend(cli, &good_buf, 1, (DWORD *)ro, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend sync RO sent");
    CHECK(WSASend(cli, &good_buf, 1, (DWORD *)ro, 0, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASend ov RO sent");

    /* Queue a datagram so WSARecv/WSARecvFrom would complete immediately if checks failed */
    CHECK(WSASend(cli, &good_buf, 1, &sent, 0, NULL, NULL) == 0 && sent == 5, "WSASend valid");
    Sleep(20);

    /* 2. WSARecv / WSARecvFrom with bad lpBuffers, RO/bad lpFlags, RO lpFromlen, RO lpNumberOfBytesRecvd */
    char rbuf[32];
    WSABUF rwb = { sizeof rbuf, rbuf };
    struct sockaddr_in from;
    CHECK(WSARecv(srv, bad_ptr, 1, &recvd, &flags, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv sync bad bufs");
    CHECK(WSARecv(srv, bad_ptr, 1, &recvd, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv ov bad bufs");
    CHECK(WSARecv(srv, straddle, 200, &recvd, &flags, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv sync straddle");
    CHECK(WSARecv(srv, straddle, 200, &recvd, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv ov straddle");
    CHECK(WSARecv(srv, &rwb, 1, &recvd, (DWORD *)ro, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv sync RO flags");
    CHECK(WSARecv(srv, &rwb, 1, &recvd, (DWORD *)ro, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv ov RO flags");
    CHECK(WSARecv(srv, &rwb, 1, &recvd, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv sync NULL flags");
    CHECK(WSARecv(srv, &rwb, 1, &recvd, NULL, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecv ov NULL flags");
    CHECK(WSARecvFrom(srv, &rwb, 1, &recvd, (DWORD *)ro, NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvFrom sync RO flags");
    CHECK(WSARecvFrom(srv, &rwb, 1, &recvd, NULL, NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvFrom sync NULL flags");
    CHECK(WSARecvFrom(srv, &rwb, 1, &recvd, (DWORD *)(uintptr_t)0x1000, NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvFrom bad flags");
    CHECK(WSARecvFrom(srv, &rwb, 1, (DWORD *)ro, &flags, NULL, NULL, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvFrom ov RO recvd");

    /* Put valid int=sizeof(from) into a read-only page for fromlen test */
    DWORD old = 0;
    VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
    *(int *)ro = sizeof from;
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    CHECK(WSARecvFrom(srv, &rwb, 1, &recvd, &flags, (struct sockaddr *)&from, (int *)ro, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvFrom RO fromlen");
    CHECK(recvfrom(srv, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, (int *)ro) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "recvfrom RO fromlen");

    /* Drain valid datagram to confirm socket still healthy */
    int fl = sizeof from;
    flags = 0;
    CHECK(WSARecvFrom(srv, &rwb, 1, &recvd, &flags, (struct sockaddr *)&from, &fl, NULL, NULL) == 0 && recvd == 5 && memcmp(rbuf, "hello", 5) == 0, "WSARecvFrom valid");

    /* 3. WSASocketW with read-only WSAPROTOCOL_INFOW (including non-zero dwProviderReserved from WSADuplicateSocketW) */
    WSAPROTOCOL_INFOW pi;
    memset(&pi, 0, sizeof pi);
    CHECK(WSADuplicateSocketW(cli, GetCurrentProcessId(), &pi) == 0, "WSADuplicateSocketW");
    VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
    memcpy(ro, &pi, sizeof pi);
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    SOCKET dup_s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, (WSAPROTOCOL_INFOW *)ro, 0, WSA_FLAG_OVERLAPPED);
    CHECK(dup_s != INVALID_SOCKET, "WSASocketW RO duplicated WSAPROTOCOL_INFOW err=%d", WSAGetLastError());
    if (dup_s != INVALID_SOCKET) closesocket(dup_s);
    CHECK(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, (WSAPROTOCOL_INFOW *)(uintptr_t)0x1000, 0, 0) == INVALID_SOCKET && WSAGetLastError() == WSAEFAULT, "WSASocketW bad info");

    WSACloseEvent(ov.hEvent);
    closesocket(cli);
    closesocket(srv);
    WSACleanup();
    (void)rw;
}

static void test_security_sd_acl(BYTE *rw, BYTE *ro, BYTE *na)
{
    /* 1. GetSecurityDescriptorLength with hostile / unmapped / overflow SDs */
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)(uintptr_t)0x1000) == 0, "GetSDLen unmapped");
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)na) == 0, "GetSDLen NOACCESS");

    /* Self-relative SD with Owner offset pointing to NOACCESS */
    BYTE *sr = rw;
    memset(sr, 0, 64);
    sr[0] = 1;
    *(WORD *)(sr + 2) = 0x8000; /* SE_SELF_RELATIVE */
    *(DWORD *)(sr + 4) = 4096;  /* points straight into na */
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)sr) == 0, "GetSDLen SR bad owner offset");

    /* Self-relative SD with 32-bit wrap / overflow offset 0xFFFFFFFC */
    *(DWORD *)(sr + 4) = 0xFFFFFFFCu;
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)sr) == 0, "GetSDLen SR overflow offset");

    /* Self-relative SD whose DACL header is readable at end of RW page, but AclSize extends into NOACCESS */
    BYTE *sr_acl = rw + 128;
    memset(sr_acl, 0, 64);
    sr_acl[0] = 1;
    *(WORD *)(sr_acl + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    DWORD dacl_off = (DWORD)((na - 8) - sr_acl);
    *(DWORD *)(sr_acl + 16) = dacl_off;
    BYTE *dacl_edge = na - 8;
    dacl_edge[0] = 2;
    dacl_edge[1] = 0;
    *(WORD *)(dacl_edge + 2) = 64; /* 64 bytes straddles into NOACCESS */
    *(WORD *)(dacl_edge + 4) = 0;
    *(WORD *)(dacl_edge + 6) = 0;
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)sr_acl) == 0, "GetSDLen SR straddling DACL");

    /* Absolute SD with unmapped Owner / Dacl / straddling Dacl */
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    abs_sd.Owner = (PSID)(uintptr_t)0x1000;
    CHECK(GetSecurityDescriptorLength(&abs_sd) == 0, "GetSDLen abs bad Owner");
    abs_sd.Owner = NULL;
    abs_sd.Dacl = (PACL)dacl_edge;
    CHECK(GetSecurityDescriptorLength(&abs_sd) == 0, "GetSDLen abs straddling Dacl");
    abs_sd.Dacl = NULL;
    CHECK(GetSecurityDescriptorLength(&abs_sd) == sizeof(SECURITY_DESCRIPTOR), "GetSDLen abs valid");

    /* Valid self-relative SD from SDDL */
    PSECURITY_DESCRIPTOR sddl_sd = NULL;
    ULONG sddl_len = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("O:WDG:WDD:(A;;GA;;;WD)", 1, &sddl_sd, &sddl_len) && sddl_sd, "SDDL valid");
    if (sddl_sd) {
        CHECK(GetSecurityDescriptorLength(sddl_sd) == sddl_len, "GetSDLen valid SR matches %lu", (unsigned long)sddl_len);
        LocalFree(sddl_sd);
    }

    /* 2. AddAccessAllowedAce on PAGE_READONLY ACL */
    PSID wd = NULL;
    CHECK(ConvertStringSidToSidA("S-1-1-0", &wd) && wd, "WD sid");
    DWORD old = 0;
    VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
    CHECK(InitializeAcl((PACL)ro, 128, ACL_REVISION), "InitAcl before RO");
    CHECK(AddAccessAllowedAce((PACL)ro, ACL_REVISION, GENERIC_READ, wd), "AddAce writable");
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);

    SetLastError(0);
    CHECK(!AddAccessAllowedAce((PACL)ro, ACL_REVISION, GENERIC_WRITE, wd) && GetLastError() == ERROR_INVALID_ACL, "AddAce RO ACL err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!AddAccessDeniedAce((PACL)ro, ACL_REVISION, GENERIC_WRITE, wd) && GetLastError() == ERROR_INVALID_ACL, "AddDeniedAce RO ACL err=%lu", GetLastError());

    /* 3. GetAce with RO out-ptr, unmapped out-ptr, bad ACL, straddling ACL */
    void *ace = NULL;
    CHECK(GetAce((PACL)ro, 0, &ace) && ace != NULL, "GetAce valid on RO ACL with RW out");
    SetLastError(0);
    CHECK(!GetAce((PACL)ro, 0, (void **)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAce RO out-ptr err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetAce((PACL)ro, 0, (void **)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAce bad out-ptr");
    SetLastError(0);
    CHECK(!GetAce((PACL)(uintptr_t)0x1000, 0, &ace) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAce bad acl");
    SetLastError(0);
    CHECK(!GetAce((PACL)dacl_edge, 0, &ace) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAce straddling acl");

    /* 4. InitializeSecurityDescriptor / SetSecurityDescriptorDacl / InitializeAcl on RO buffer */
    CHECK(!InitializeSecurityDescriptor((PSECURITY_DESCRIPTOR)ro, SECURITY_DESCRIPTOR_REVISION) && GetLastError() == ERROR_INVALID_PARAMETER, "InitSD RO");
    CHECK(!InitializeAcl((PACL)ro, 64, ACL_REVISION) && GetLastError() == ERROR_INVALID_PARAMETER, "InitAcl RO");
    VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
    CHECK(InitializeSecurityDescriptor((PSECURITY_DESCRIPTOR)ro, SECURITY_DESCRIPTOR_REVISION), "InitSD RW");
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    CHECK(!SetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)ro, TRUE, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "SetSDDacl RO");

    if (wd) LocalFree(wd);
}

static void test_cryptoapi(BYTE *rw, BYTE *ro, BYTE *na)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW");
    if (!prov) return;

    /* 1. CryptHashData with NULL + n>0, unmapped ptr, guard-straddling ptr, and valid 0-len */
    HCRYPTHASH h = 0;
    CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h) && h, "CryptCreateHash");
    if (h) {
        SetLastError(0);
        CHECK(!CryptHashData(h, NULL, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptHashData NULL len=16 err=%#lx", GetLastError());
        SetLastError(0);
        CHECK(!CryptHashData(h, (const BYTE *)(uintptr_t)0x1000, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptHashData bad ptr");
        SetLastError(0);
        CHECK(!CryptHashData(h, na - 4, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptHashData straddle");
        CHECK(CryptHashData(h, NULL, 0, 0), "CryptHashData NULL len=0 succeeds");
        CHECK(CryptHashData(h, (const BYTE *)"abc", 3, 0), "CryptHashData valid");
        BYTE dig[32]; DWORD dlen = sizeof dig;
        CHECK(CryptGetHashParam(h, HP_HASHVAL, dig, &dlen, 0) && dlen == 32, "CryptGetHashParam valid");
        CryptDestroyHash(h);
    }

    /* 2. CryptGenKey / CryptEncrypt / CryptDecrypt / CryptExportKey / CryptGetKeyParam with RO / unmapped out-ptrs */
    SetLastError(0);
    CHECK(!CryptGenKey(prov, CALG_AES_128, CRYPT_EXPORTABLE, (HCRYPTKEY *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGenKey RO phKey");
    SetLastError(0);
    CHECK(!CryptGenKey(prov, CALG_AES_128, CRYPT_EXPORTABLE, (HCRYPTKEY *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGenKey bad phKey");

    HCRYPTKEY k = 0;
    CHECK(CryptGenKey(prov, CALG_AES_128, CRYPT_EXPORTABLE, &k) && k, "CryptGenKey AES-128");
    if (k) {
        DWORD old = 0;
        VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
        *(DWORD *)ro = 16;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);

        BYTE buf[64] = "0123456789abcdef";
        SetLastError(0);
        CHECK(!CryptEncrypt(k, 0, TRUE, 0, buf, (DWORD *)ro, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptEncrypt RO len");
        SetLastError(0);
        CHECK(!CryptEncrypt(k, 0, TRUE, 0, buf, (DWORD *)(uintptr_t)0x1000, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptEncrypt bad len");
        SetLastError(0);
        CHECK(!CryptDecrypt(k, 0, TRUE, 0, buf, (DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptDecrypt RO len");
        SetLastError(0);
        CHECK(!CryptDecrypt(k, 0, TRUE, 0, buf, (DWORD *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptDecrypt bad len");
        SetLastError(0);
        CHECK(!CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, NULL, (DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptExportKey RO len");
        SetLastError(0);
        CHECK(!CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, NULL, (DWORD *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptExportKey bad len");
        SetLastError(0);
        CHECK(!CryptGetKeyParam(k, KP_ALGID, NULL, (DWORD *)ro, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGetKeyParam RO len");
        SetLastError(0);
        CHECK(!CryptGetKeyParam(k, KP_ALGID, NULL, (DWORD *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGetKeyParam bad len");

        /* 3. CryptSetKeyParam(KP_IV / KP_MODE / KP_PADDING) with unmapped & guard-straddling pbData */
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_IV, (const BYTE *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_IV bad");
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_IV, na - 4, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_IV straddle");
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_MODE, (const BYTE *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_MODE bad");
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_MODE, na - 2, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_MODE straddle");
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_PADDING, (const BYTE *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_PADDING bad");
        SetLastError(0);
        CHECK(!CryptSetKeyParam(k, KP_PADDING, na - 2, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetKeyParam KP_PADDING straddle");

        /* Verify valid encrypt/decrypt/setkeyparam round-trip still works */
        DWORD mode = CRYPT_MODE_CBC, pad = PKCS5_PADDING;
        BYTE iv[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        CHECK(CryptSetKeyParam(k, KP_MODE, (const BYTE *)&mode, 0), "SetKeyParam KP_MODE valid");
        CHECK(CryptSetKeyParam(k, KP_PADDING, (const BYTE *)&pad, 0), "SetKeyParam KP_PADDING valid");
        CHECK(CryptSetKeyParam(k, KP_IV, iv, 0), "SetKeyParam KP_IV valid");
        DWORD dlen = 16;
        CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &dlen, sizeof buf) && dlen == 32, "CryptEncrypt valid");
        CHECK(CryptDecrypt(k, 0, TRUE, 0, buf, &dlen) && dlen == 16 && memcmp(buf, "0123456789abcdef", 16) == 0, "CryptDecrypt valid");
        CryptDestroyKey(k);
    }

    /* 4. CryptGetProvParam + RSA key export/getparam/encrypt/decrypt/sign/verify with RO / unmapped pointers */
    SetLastError(0);
    CHECK(!CryptGetProvParam(prov, PP_NAME, NULL, (DWORD *)ro, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGetProvParam RO len");
    SetLastError(0);
    CHECK(!CryptGetProvParam(prov, PP_NAME, NULL, (DWORD *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGetProvParam bad len");

    HCRYPTKEY rk = 0;
    CHECK(CryptGenKey(prov, AT_KEYEXCHANGE, (512u << 16) | CRYPT_EXPORTABLE, &rk) && rk, "CryptGenKey RSA-512");
    if (rk) {
        DWORD old = 0;
        VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
        *(DWORD *)ro = 64;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);

        BYTE rbuf[128] = "rsa test";
        SetLastError(0);
        CHECK(!CryptExportKey(rk, 0, PUBLICKEYBLOB, 0, NULL, (DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "RSA CryptExportKey RO len");
        SetLastError(0);
        CHECK(!CryptGetKeyParam(rk, KP_KEYLEN, NULL, (DWORD *)ro, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "RSA CryptGetKeyParam RO len");
        SetLastError(0);
        CHECK(!CryptEncrypt(rk, 0, TRUE, 0, rbuf, (DWORD *)ro, sizeof rbuf) && GetLastError() == ERROR_INVALID_PARAMETER, "RSA CryptEncrypt RO len");
        SetLastError(0);
        CHECK(!CryptDecrypt(rk, 0, TRUE, 0, rbuf, (DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "RSA CryptDecrypt RO len");

        HCRYPTHASH sh = 0;
        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &sh) && sh, "RSA sign hash");
        if (sh) {
            CHECK(CryptHashData(sh, (const BYTE *)"sigmsg", 6, 0), "RSA sign HashData");
            SetLastError(0);
            CHECK(!CryptSignHashW(sh, AT_KEYEXCHANGE, NULL, 0, NULL, (DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptSignHashW RO len");
            BYTE sig[64]; DWORD slen = sizeof sig;
            CHECK(CryptSignHashW(sh, AT_KEYEXCHANGE, NULL, 0, sig, &slen) && slen == 64, "CryptSignHashW valid");
            SetLastError(0);
            CHECK(!CryptVerifySignatureW(sh, (const BYTE *)(uintptr_t)0x1000, slen, rk, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptVerifySignatureW bad sig");
            SetLastError(0);
            CHECK(!CryptVerifySignatureW(sh, na - 4, slen, rk, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptVerifySignatureW straddle sig");
            CHECK(CryptVerifySignatureW(sh, sig, slen, rk, NULL, 0), "CryptVerifySignatureW valid");
            CryptDestroyHash(sh);
        }
        CryptDestroyKey(rk);
    }

    CryptReleaseContext(prov, 0);
    (void)rw;
}

int main(void)
{
    BYTE *ro = NULL, *na = NULL;
    BYTE *rw = alloc_guarded_pages(&ro, &na);
    CHECK(rw != NULL, "alloc_guarded_pages");
    if (rw) {
        test_winsock(rw, ro, na);
        test_security_sd_acl(rw, ro, na);
        test_cryptoapi(rw, ro, na);
        VirtualFree(rw, 0, MEM_RELEASE);
    }
    if (fails) {
        fprintf(stderr, "WAVE_950 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_950 OK\n");
    return 0;
}
