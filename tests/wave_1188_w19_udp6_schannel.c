/*
 * Wave 1188: Win11 26100 Wave #19 residual parity:
 *   1. iphlpapi!GetExtendedUdpTable(AF_INET6, UDP_TABLE_BASIC / UDP_TABLE_OWNER_PID)
 *      returns SIZEOF_UDP6TABLE*(N) = 4 + N * row_size + ALIGN_SIZE(8) without
 *      overrunning past 4 + N * row_size or touching trailing guard pages.
 *   2. schannel!SslGetMaximumKeySize(dwReserved) returns 2048 for any dwReserved
 *      without modifying GetLastError().
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

static void test_udp6_align_size(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        WSACleanup();
        return;
    }

    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_addr.s6_addr[15] = 1; /* ::1 */
    CHECK(bind(s, (struct sockaddr *)&sin6, (int)sizeof(sin6)) == 0, "bind ::1");
    int slen = (int)sizeof(sin6);
    CHECK(getsockname(s, (struct sockaddr *)&sin6, &slen) == 0 && sin6.sin6_port != 0, "getsockname");

    /* UDP_TABLE_BASIC: 4 + N * 24 + 8 (ALIGN_SIZE) */
    DWORD sz = 0;
    DWORD rc = GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET6, UDP_TABLE_BASIC, 0);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER, "UDP6 basic NULL probe returns ERROR_INSUFFICIENT_BUFFER");
    CHECK(sz >= 4u + 24u + 8u && ((sz - 4u) % 24u) == 8u, "UDP6 basic size includes ALIGN_SIZE (+8)");

    /* Passing 4 + N * 24 (without +8) must still return ERROR_INSUFFICIENT_BUFFER */
    DWORD short_sz = sz - 8u;
    BYTE *tmp = (BYTE *)malloc(sz);
    CHECK(tmp != NULL, "malloc tmp");
    if (tmp) {
        rc = GetExtendedUdpTable(tmp, &short_sz, FALSE, AF_INET6, UDP_TABLE_BASIC, 0);
        CHECK(rc == ERROR_INSUFFICIENT_BUFFER && short_sz >= sz, "UDP6 basic rejects size without ALIGN_SIZE");
        free(tmp);
    }

    /* Exact buffer against PAGE_NOACCESS guard page: populates 24-byte rows & preserves trailing 8 bytes */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages && sz <= 4096u) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard");
        int ok = 0, found = 0, sentinel_ok = 0;
        for (int tries = 0; tries < 4 && sz <= 4096u; tries++) {
            BYTE *exact = pages + 4096u - sz;
            memset(exact, 0xA5, sz);
            DWORD sz2 = sz;
            rc = GetExtendedUdpTable(exact, &sz2, FALSE, AF_INET6, UDP_TABLE_BASIC, 0);
            if (rc == ERROR_INSUFFICIENT_BUFFER) { sz = sz2; continue; }
            if (rc == NO_ERROR) {
                DWORD n = 0;
                memcpy(&n, exact, 4);
                ok = (n >= 1u && sz2 == 4u + n * 24u + 8u);
                sentinel_ok = 1;
                for (DWORD k = 4u + n * 24u; k < sz2; k++) {
                    if (exact[k] != 0xA5) sentinel_ok = 0;
                }
                for (DWORD i = 0; i < n; i++) {
                    DWORD port = 0;
                    memcpy(&port, exact + 4u + i * 24u + 20u, 4);
                    if ((USHORT)port == sin6.sin6_port) { found = 1; break; }
                }
            }
            break;
        }
        CHECK(ok, "UDP6 basic exact fill size == 4 + n*24 + 8");
        CHECK(found, "UDP6 basic contains bound socket port at 24-byte stride");
        CHECK(sentinel_ok, "UDP6 basic does not write past 4 + n*24");
        VirtualFree(pages, 0, MEM_RELEASE);
    } else if (pages) {
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* UDP_TABLE_OWNER_PID: 4 + N * 28 + 8 (ALIGN_SIZE) */
    DWORD pid_sz = 0;
    rc = GetExtendedUdpTable(NULL, &pid_sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER, "UDP6 owner_pid NULL probe returns ERROR_INSUFFICIENT_BUFFER");
    CHECK(pid_sz >= 4u + 28u + 8u && ((pid_sz - 4u) % 28u) == 8u, "UDP6 owner_pid size includes ALIGN_SIZE (+8)");

    /* UDP_TABLE_OWNER_PID fill finds our socket and PID */
    BYTE *pbuf = (BYTE *)malloc(pid_sz + 1024u);
    CHECK(pbuf != NULL, "malloc pbuf");
    if (pbuf) {
        DWORD p2 = pid_sz + 1024u;
        rc = GetExtendedUdpTable(pbuf, &p2, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        CHECK(rc == NO_ERROR, "UDP6 owner_pid fill NO_ERROR");
        if (rc == NO_ERROR) {
            DWORD n = 0;
            memcpy(&n, pbuf, 4);
            CHECK(n >= 1u && p2 == 4u + n * 28u + 8u, "UDP6 owner_pid returned size == 4 + n*28 + 8");
            int found_pid = 0;
            DWORD self = GetCurrentProcessId();
            for (DWORD i = 0; i < n; i++) {
                DWORD port = 0, pid = 0;
                memcpy(&port, pbuf + 4u + i * 28u + 20u, 4);
                memcpy(&pid,  pbuf + 4u + i * 28u + 24u, 4);
                if ((USHORT)port == sin6.sin6_port && pid == self) { found_pid = 1; break; }
            }
            CHECK(found_pid, "UDP6 owner_pid finds bound socket with current PID");
        }
        free(pbuf);
    }

    closesocket(s);
    WSACleanup();
}

static void test_schannel_max_key_size(void)
{
    HMODULE hm = LoadLibraryA("schannel.dll");
    CHECK(hm != NULL, "LoadLibraryA(schannel.dll)");
    if (!hm) return;

    DWORD (WINAPI *pMaxKey)(DWORD) = (DWORD (WINAPI *)(DWORD))(void *)GetProcAddress(hm, "SslGetMaximumKeySize");
    CHECK(pMaxKey != NULL, "GetProcAddress(SslGetMaximumKeySize)");
    if (pMaxKey) {
        SetLastError(99);
        DWORD r0 = pMaxKey(0);
        DWORD e0 = GetLastError();
        CHECK(r0 == 2048 && e0 == 99, "SslGetMaximumKeySize(0) == 2048 preserving GLE=99");

        SetLastError(0);
        DWORD r1 = pMaxKey(1);
        DWORD e1 = GetLastError();
        CHECK(r1 == 2048 && e1 == 0, "SslGetMaximumKeySize(1) == 2048 preserving GLE=0");

        SetLastError(12345);
        DWORD r2 = pMaxKey(0xFFFFFFFFu);
        DWORD e2 = GetLastError();
        CHECK(r2 == 2048 && e2 == 12345, "SslGetMaximumKeySize(0xFFFFFFFF) == 2048 preserving GLE=12345");
    }

    FreeLibrary(hm);
}

int main(void)
{
    test_udp6_align_size();
    test_schannel_max_key_size();
    if (g_fail) {
        fprintf(stderr, "WAVE_1188 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1188 OK\n");
    return 0;
}
