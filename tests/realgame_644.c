/*
 * Wave 644 regression test (Embers of the Uncrowned):
 * 1. IcmpSendEcho accepts exact sizeof(ICMP_ECHO_REPLY) + RequestSize (no +8), rejects -1
 *    with IP_GENERAL_FAILURE; IcmpSendEcho2 requires +8 and sets Reserved == 0 on failed/timed-out
 *    async reply so IcmpParseReplies returns 0.
 * 2. FormatMessageW/A(FORMAT_MESSAGE_FROM_SYSTEM, ..., 1450 / 10055 / 1816, ...) returns
 *    proper non-empty system error messages cleanly on both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); } \
} while (0)

static void test_icmp(void)
{
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    char req[12] = "embers_ping";
    /* Exact sync IcmpSendEcho minimum: sizeof(ICMP_ECHO_REPLY) + sizeof(req) (no +8). */
    BYTE exact_buf[sizeof(ICMP_ECHO_REPLY) + sizeof(req)];
    memset(exact_buf, 0, sizeof(exact_buf));

    SetLastError(0);
    DWORD n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, (WORD)sizeof(req),
                           NULL, exact_buf, (DWORD)sizeof(exact_buf), 1000);
    DWORD err = GetLastError();
    CHECK(n == 1 || (n == 0 && err != IP_GENERAL_FAILURE));
    if (n == 1) {
        ICMP_ECHO_REPLY *r = (ICMP_ECHO_REPLY *)exact_buf;
        CHECK(r->Status == IP_SUCCESS && r->DataSize == sizeof(req) && memcmp(r->Data, req, sizeof(req)) == 0);
        CHECK(IcmpParseReplies(exact_buf, (DWORD)sizeof(exact_buf)) == 1);
    }

    /* One byte smaller fails with IP_GENERAL_FAILURE (Win10+; IP_BUF_TOO_SMALL was 2003). */
    SetLastError(0);
    n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, (WORD)sizeof(req),
                     NULL, exact_buf, (DWORD)sizeof(exact_buf) - 1, 1000);
    CHECK(n == 0 && GetLastError() == IP_GENERAL_FAILURE);

    /* IcmpSendEcho2 requires +8 bytes for ICMP error header. */
    SetLastError(0);
    n = IcmpSendEcho2(h, NULL, NULL, NULL, htonl(INADDR_LOOPBACK), req, (WORD)sizeof(req),
                      NULL, exact_buf, (DWORD)sizeof(exact_buf), 1000);
    CHECK(n == 0 && GetLastError() == IP_GENERAL_FAILURE);

    /* Async IcmpSendEcho2 against unroutable TEST-NET-1 (192.0.2.1) with short timeout:
     * put_reply4 must write Reserved == 0 so IcmpParseReplies returns 0. */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    if (ev) {
        BYTE async_buf[sizeof(ICMP_ECHO_REPLY) + sizeof(req) + 64];
        memset(async_buf, 0xA5, sizeof(async_buf));
        SetLastError(0);
        DWORD r2 = IcmpSendEcho2(h, ev, NULL, NULL, htonl(0xC0000201u), req, (WORD)sizeof(req),
                                 NULL, async_buf, (DWORD)sizeof(async_buf), 50);
        CHECK(r2 == 0 && GetLastError() == ERROR_IO_PENDING);
        if (r2 == 0 && GetLastError() == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0);
            ICMP_ECHO_REPLY *ar = (ICMP_ECHO_REPLY *)async_buf;
            if (ar->Status != IP_SUCCESS && ar->Status != IP_TTL_EXPIRED_TRANSIT && ar->Status != IP_DEST_HOST_UNREACHABLE) {
                CHECK(ar->Reserved == 0);
                CHECK(IcmpParseReplies(async_buf, (DWORD)sizeof(async_buf)) == 0);
                CHECK(GetLastError() == ar->Status);
            }
        }
        CloseHandle(ev);
    }

    CHECK(IcmpCloseHandle(h));
}

static void test_format_message(void)
{
    static const DWORD ids[] = { 1450 /* ERROR_NO_SYSTEM_RESOURCES */, 10055 /* WSAENOBUFS */, 1816 /* ERROR_NOT_ENOUGH_QUOTA */ };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        WCHAR wbuf[256];
        char abuf[256];
        memset(wbuf, 0, sizeof(wbuf));
        memset(abuf, 0, sizeof(abuf));
        DWORD wn = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                  NULL, ids[i], 0, wbuf, 256, NULL);
        CHECK(wn > 0 && wbuf[0] != 0);
        DWORD an = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                  NULL, ids[i], 0, abuf, 256, NULL);
        CHECK(an > 0 && abuf[0] != 0);
    }
}

int main(void)
{
    test_icmp();
    test_format_message();
    if (g_fail) {
        printf("REALGAME_644 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("REALGAME_644 OK (%d checks)\n", g_pass);
    return 0;
}
