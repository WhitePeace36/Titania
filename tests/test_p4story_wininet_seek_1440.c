/* Regression test for P4Story launcher P0 WinINet seekable spool & InternetSetFilePointer.
 * Covers: exact MFC CFile::GetLength() / CHttpFile::Seek sequence on 9640-byte payload,
 * mid-stream rewind/forward/end seeks, InternetReadFileExA, InternetQueryDataAvailable after rewind,
 * chunked transfer-encoding FILE_END drain, >1 MiB unlinked temp-fd spill, streaming forward seek
 * past arrived bytes, 64-bit lpDistanceToMoveHigh & 0xFFFFFFFF disambiguation, probe safety,
 * error parity (NO_CACHE_WRITE, unsent, negative seek, bad method, wrong handle type), and re-send reset. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static SOCKET g_listen_sock = INVALID_SOCKET;
static volatile LONG g_stop_srv = 0;
static HANDLE g_slow_go = NULL;
static HANDLE g_susp_go = NULL;
static volatile LONG g_resend_seq = 0;

static unsigned char pattern_byte(size_t i)
{
    return (unsigned char)((i * 131u + (i >> 8) * 17u + 0x5Au) & 0xFFu);
}

static int send_all(SOCKET s, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    size_t done = 0;
    while (done < len) {
        int chunk = (len - done) > 65536u ? 65536 : (int)(len - done);
        int w = send(s, p + done, chunk, 0);
        if (w <= 0) return 0;
        done += (size_t)w;
    }
    return 1;
}

static void handle_client(SOCKET c)
{
    char req[4096];
    int n = 0;
    while (n < (int)sizeof(req) - 1) {
        int r = recv(c, req + n, (int)sizeof(req) - 1 - n, 0);
        if (r <= 0) break;
        n += r;
        req[n] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }
    if (n <= 0) return;

    char method[16] = "GET";
    char path[128] = "/";
    if (sscanf(req, "%15s %127s", method, path) != 2) return;

    if (!strcmp(path, "/patch.zip")) {
        const size_t sz = 9640;
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
            (unsigned)sz);
        unsigned char *body = (unsigned char *)malloc(sz);
        if (!body) return;
        for (size_t i = 0; i < sz; i++) body[i] = pattern_byte(i);
        send_all(c, hdr, (size_t)hlen);
        send_all(c, body, sz);
        free(body);
    } else if (!strcmp(path, "/chunked")) {
        const size_t sz = 12345;
        const char hdr[] = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        send_all(c, hdr, sizeof(hdr) - 1);
        size_t off = 0;
        unsigned char chunk[1024];
        while (off < sz) {
            size_t take = (sz - off) < sizeof(chunk) ? (sz - off) : sizeof(chunk);
            for (size_t i = 0; i < take; i++) chunk[i] = pattern_byte(off + i + 7u);
            char chdr[32];
            int clen = snprintf(chdr, sizeof(chdr), "%x\r\n", (unsigned)take);
            if (!send_all(c, chdr, (size_t)clen)) break;
            if (!send_all(c, chunk, take)) break;
            if (!send_all(c, "\r\n", 2)) break;
            off += take;
        }
        send_all(c, "0\r\n\r\n", 5);
    } else if (!strcmp(path, "/big")) {
        const size_t sz = 1572864; /* 1.5 MiB > 1 MiB RAM threshold */
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
            (unsigned)sz);
        send_all(c, hdr, (size_t)hlen);
        unsigned char blk[16384];
        size_t off = 0;
        while (off < sz) {
            size_t take = (sz - off) < sizeof(blk) ? (sz - off) : sizeof(blk);
            for (size_t i = 0; i < take; i++) blk[i] = pattern_byte(off + i + 31u);
            if (!send_all(c, blk, take)) break;
            off += take;
        }
    } else if (!strcmp(path, "/slow")) {
        const size_t sz = 300;
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
            (unsigned)sz);
        unsigned char body[300];
        for (size_t i = 0; i < sz; i++) body[i] = pattern_byte(i + 53u);
        send_all(c, hdr, (size_t)hlen);
        send_all(c, body, 100);
        WaitForSingleObject(g_slow_go, 4000);
        send_all(c, body + 100, 200);
    } else if (!strcmp(path, "/susp")) {
        const size_t sz = 200;
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
            (unsigned)sz);
        unsigned char body[200];
        for (size_t i = 0; i < sz; i++) body[i] = pattern_byte(i + 71u);
        send_all(c, hdr, (size_t)hlen);
        send_all(c, body, 32);
        WaitForSingleObject(g_susp_go, 4000);
        send_all(c, body + 32, 168);
    } else if (!strcmp(path, "/head")) {
        const char hdr[] = "HTTP/1.1 200 OK\r\nContent-Length: 9999\r\nConnection: close\r\n\r\n";
        send_all(c, hdr, sizeof(hdr) - 1);
    } else if (!strcmp(path, "/nocontent")) {
        const char hdr[] = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        send_all(c, hdr, sizeof(hdr) - 1);
    } else if (!strcmp(path, "/hello")) {
        const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world";
        send_all(c, resp, sizeof(resp) - 1);
    } else if (!strcmp(path, "/resend")) {
        LONG seq = InterlockedIncrement(&g_resend_seq);
        const char *b = (seq == 1) ? "FIRST-BODY" : "SECOND-BODY-LONGER";
        char resp[256];
        int rlen = snprintf(resp, sizeof(resp),
            "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
            (unsigned)strlen(b), b);
        send_all(c, resp, (size_t)rlen);
    } else {
        const char resp[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(c, resp, sizeof(resp) - 1);
    }
}

static DWORD WINAPI server_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop_srv, 0, 0)) {
        SOCKET c = accept(g_listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        handle_client(c);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    return 0;
}

static DWORD read_exact(HINTERNET h, unsigned char *buf, DWORD want)
{
    DWORD total = 0;
    while (total < want) {
        DWORD got = 0;
        if (!InternetReadFile(h, buf + total, want - total, &got)) return (DWORD)-1;
        if (got == 0) break;
        total += got;
    }
    return total;
}

static int verify_pattern(const unsigned char *buf, size_t len, size_t start_off, size_t salt)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != pattern_byte(start_off + i + salt)) return 0;
    }
    return 1;
}

struct SuspReadCtx {
    HINTERNET h;
    HANDLE entered;
    DWORD got;
    BOOL ok;
    unsigned char buf[200];
};

static DWORD WINAPI susp_reader_thread(void *arg)
{
    struct SuspReadCtx *ctx = (struct SuspReadCtx *)arg;
    SetEvent(ctx->entered);
    ctx->got = 0;
    ctx->ok = InternetReadFile(ctx->h, ctx->buf, sizeof(ctx->buf), &ctx->got);
    return 0;
}

struct AsyncCtx {
    HANDLE done_ev;
    HANDLE closed_ev;
    DWORD_PTR res;
    DWORD err;
};

static void CALLBACK async_cb(HINTERNET h, DWORD_PTR ctx_p, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)len;
    struct AsyncCtx *ac = (struct AsyncCtx *)ctx_p;
    if (!ac) return;
    if (status == INTERNET_STATUS_REQUEST_COMPLETE && info) {
        INTERNET_ASYNC_RESULT *r = (INTERNET_ASYNC_RESULT *)info;
        ac->res = r->dwResult;
        ac->err = r->dwError;
        SetEvent(ac->done_ev);
    } else if (status == INTERNET_STATUS_HANDLE_CLOSING) {
        SetEvent(ac->closed_ev);
    }
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("FAIL WSAStartup\n");
        return 1;
    }

    g_slow_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_susp_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_slow_go != NULL && g_susp_go != NULL, "CreateEvent");

    g_listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(g_listen_sock != INVALID_SOCKET, "socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(g_listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    CHECK(listen(g_listen_sock, 16) == 0, "listen");
    int alen = (int)sizeof(addr);
    CHECK(getsockname(g_listen_sock, (struct sockaddr *)&addr, &alen) == 0, "getsockname");
    unsigned short port = ntohs(addr.sin_port);

    HANDLE srv = CreateThread(NULL, 0, server_thread, NULL, 0, NULL);
    CHECK(srv != NULL, "CreateThread server");

    HINTERNET ses = InternetOpenA("P4StoryLauncher/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");

    /* 1. Exact P4Story MFC launcher sequence: InternetOpenUrlA -> GetLength (CUR/END/BEG) -> Read + Rewind/Ex/Avail */
    {
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/patch.zip", (unsigned)port);
        HINTERNET h = InternetOpenUrlA(ses, url, NULL, 0, 0, 0);
        CHECK(h != NULL, "InternetOpenUrlA /patch.zip");
        if (h) {
            SetLastError(0xdead);
            DWORD p0 = InternetSetFilePointer(h, 0, NULL, FILE_CURRENT, 0);
            CHECK(p0 == 0 && GetLastError() == ERROR_SUCCESS, "MFC FILE_CURRENT pos=%lu", (unsigned long)p0);

            SetLastError(0xdead);
            DWORD pend = InternetSetFilePointer(h, 0, NULL, FILE_END, 0);
            CHECK(pend == 9640 && GetLastError() == ERROR_SUCCESS, "MFC FILE_END len=%lu", (unsigned long)pend);

            SetLastError(0xdead);
            DWORD pbeg = InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0);
            CHECK(pbeg == 0 && GetLastError() == ERROR_SUCCESS, "MFC FILE_BEGIN pos=%lu", (unsigned long)pbeg);

            unsigned char *buf = (unsigned char *)malloc(9640);
            CHECK(buf != NULL, "malloc 9640");
            if (buf) {
                DWORD got = read_exact(h, buf, 9640);
                CHECK(got == 9640 && verify_pattern(buf, 9640, 0, 0), "patch.zip full read got=%lu", (unsigned long)got);

                /* 2. Rewind, InternetQueryDataAvailable, FILE_CURRENT +/-, InternetReadFileExA, FILE_END negative */
                SetLastError(0xdead);
                CHECK(InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "rewind to 0");
                DWORD av = 0;
                CHECK(InternetQueryDataAvailable(h, &av, 0, 0) && av == 9640, "QueryDataAvailable after rewind av=%lu", (unsigned long)av);

                DWORD got2 = read_exact(h, buf, 100);
                CHECK(got2 == 100 && verify_pattern(buf, 100, 0, 0), "re-read first 100");

                CHECK(InternetSetFilePointer(h, 500, NULL, FILE_CURRENT, 0) == 600 && GetLastError() == ERROR_SUCCESS, "FILE_CURRENT +500");
                got2 = read_exact(h, buf, 64);
                CHECK(got2 == 64 && verify_pattern(buf, 64, 600, 0), "read at 600");

                CHECK(InternetSetFilePointer(h, -200, NULL, FILE_CURRENT, 0) == 464 && GetLastError() == ERROR_SUCCESS, "FILE_CURRENT -200");
                INTERNET_BUFFERSA ib;
                memset(&ib, 0, sizeof(ib));
                ib.dwStructSize = sizeof(ib);
                ib.lpvBuffer = buf;
                ib.dwBufferLength = 64;
                CHECK(InternetReadFileExA(h, &ib, 0, 0) && ib.dwBufferLength == 64 && verify_pattern(buf, 64, 464, 0),
                    "InternetReadFileExA at 464 got=%lu", (unsigned long)ib.dwBufferLength);

                CHECK(InternetSetFilePointer(h, -16, NULL, FILE_END, 0) == 9624 && GetLastError() == ERROR_SUCCESS, "FILE_END -16");
                DWORD tail = 0;
                CHECK(InternetReadFile(h, buf, 100, &tail) && tail == 16 && verify_pattern(buf, 16, 9624, 0), "tail read got=%lu", (unsigned long)tail);
                DWORD eof_n = 99;
                CHECK(InternetReadFile(h, buf, 100, &eof_n) && eof_n == 0, "eof read got=%lu", (unsigned long)eof_n);
                free(buf);
            }
            InternetCloseHandle(h);
        }
    }

    /* 3. Chunked transfer-encoding (no Content-Length): FILE_END drains spool + rewind + read */
    {
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/chunked", (unsigned)port);
        HINTERNET h = InternetOpenUrlA(ses, url, NULL, 0, 0, 0);
        CHECK(h != NULL, "InternetOpenUrlA /chunked");
        if (h) {
            SetLastError(0xdead);
            DWORD clen = InternetSetFilePointer(h, 0, NULL, FILE_END, 0);
            CHECK(clen == 12345 && GetLastError() == ERROR_SUCCESS, "chunked FILE_END=%lu", (unsigned long)clen);
            CHECK(InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "chunked rewind");
            DWORD av = 0;
            CHECK(InternetQueryDataAvailable(h, &av, 0, 0) && av == 12345, "chunked avail=%lu", (unsigned long)av);
            unsigned char *buf = (unsigned char *)malloc(12345);
            if (buf) {
                DWORD got = read_exact(h, buf, 12345);
                CHECK(got == 12345 && verify_pattern(buf, 12345, 0, 7u), "chunked full read got=%lu", (unsigned long)got);
                CHECK(InternetSetFilePointer(h, -100, NULL, FILE_END, 0) == 12245 && GetLastError() == ERROR_SUCCESS, "chunked FILE_END -100");
                got = read_exact(h, buf, 100);
                CHECK(got == 100 && verify_pattern(buf, 100, 12245, 7u), "chunked tail read");
                free(buf);
            }
            InternetCloseHandle(h);
        }
    }

    /* 4. >1 MiB (1.5 MiB) disk-spill to unlinked temp fd + rewind + straddle 1 MiB boundary + tail */
    {
        const size_t sz = 1572864;
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/big", (unsigned)port);
        HINTERNET h = InternetOpenUrlA(ses, url, NULL, 0, 0, 0);
        CHECK(h != NULL, "InternetOpenUrlA /big");
        if (h) {
            CHECK(InternetSetFilePointer(h, 0, NULL, FILE_END, 0) == (DWORD)sz && GetLastError() == ERROR_SUCCESS, "big FILE_END");
            CHECK(InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "big FILE_BEGIN");
            unsigned char *buf = (unsigned char *)malloc(sz);
            if (buf) {
                DWORD got = read_exact(h, buf, (DWORD)sz);
                CHECK(got == (DWORD)sz && verify_pattern(buf, sz, 0, 31u), "big initial read got=%lu", (unsigned long)got);

                /* Rewind to 0 and verify first 4 KiB from disk spool */
                CHECK(InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "big rewind 0");
                got = read_exact(h, buf, 4096);
                CHECK(got == 4096 && verify_pattern(buf, 4096, 0, 31u), "big reread head");

                /* Straddle the 1 MiB spill boundary */
                DWORD cross = (1u << 20) - 128u;
                CHECK(InternetSetFilePointer(h, (LONG)cross, NULL, FILE_BEGIN, 0) == cross && GetLastError() == ERROR_SUCCESS, "big seek cross");
                got = read_exact(h, buf, 256);
                CHECK(got == 256 && verify_pattern(buf, 256, cross, 31u), "big reread cross 1MiB");

                /* Tail via FILE_END */
                CHECK(InternetSetFilePointer(h, -4096, NULL, FILE_END, 0) == (DWORD)(sz - 4096) && GetLastError() == ERROR_SUCCESS, "big FILE_END -4096");
                got = read_exact(h, buf, 4096);
                CHECK(got == 4096 && verify_pattern(buf, 4096, sz - 4096, 31u), "big reread tail");
                free(buf);
            }
            InternetCloseHandle(h);
        }
    }

    /* 5. Streaming forward seek past currently arrived bytes */
    {
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/slow", (unsigned)port);
        HINTERNET h = InternetOpenUrlA(ses, url, NULL, 0, 0, 0);
        CHECK(h != NULL, "InternetOpenUrlA /slow");
        if (h) {
            unsigned char buf[300];
            DWORD got = read_exact(h, buf, 50);
            CHECK(got == 50 && verify_pattern(buf, 50, 0, 53u), "slow first 50");

            /* Seek past arrived 100 bytes before signaling server */
            CHECK(InternetSetFilePointer(h, 150, NULL, FILE_BEGIN, 0) == 150 && GetLastError() == ERROR_SUCCESS, "slow forward seek 150");
            SetEvent(g_slow_go);

            got = read_exact(h, buf, 150);
            CHECK(got == 150 && verify_pattern(buf, 150, 150, 53u), "slow read 150..299 got=%lu", (unsigned long)got);

            /* Rewind to 0: drained bytes 50..149 must also be intact in spool */
            CHECK(InternetSetFilePointer(h, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "slow rewind 0");
            got = read_exact(h, buf, 300);
            CHECK(got == 300 && verify_pattern(buf, 300, 0, 53u), "slow full reread 0..299");
            InternetCloseHandle(h);
        }
    }

    /* 6. 64-bit lpDistanceToMoveHigh, 0xFFFFFFFF disambiguation, probe safety, errors & re-send reset */
    {
        HINTERNET c = InternetConnectA(ses, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        CHECK(c != NULL, "InternetConnectA");

        /* Session / connect / NULL handle type errors */
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(NULL, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_HANDLE, "NULL handle");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(ses, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "session handle");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(c, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "connect handle");

        /* Unsent request -> ERROR_INTERNET_INVALID_OPERATION (12016) */
        HINTERNET r = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, 0, 0);
        CHECK(r != NULL, "HttpOpenRequestA /hello");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "unsent request");

        CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0), "HttpSendRequestA /hello");

        /* Bad move methods -> ERROR_INVALID_PARAMETER (87) */
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, 0, NULL, 3, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "method 3");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, 0, NULL, 7, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "method 7");

        /* Bad/read-only lpDistanceToMoveHigh pointer probing */
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, 0, (LONG *)(uintptr_t)0x1000, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "bad high ptr");
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            SetLastError(0xdead);
            CHECK(InternetSetFilePointer(r, 0, (LONG *)ro, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "readonly high ptr");
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* 64-bit high non-NULL: >4 GiB + 0xFFFFFFFF low DWORD with GLE==0 */
        LONG hi = 1;
        SetLastError(0xdead);
        DWORD lo = InternetSetFilePointer(r, 0x10, &hi, FILE_BEGIN, 0);
        CHECK(lo == 0x10 && hi == 1 && GetLastError() == ERROR_SUCCESS, "64-bit >4GiB lo=0x%lx hi=%ld", (unsigned long)lo, (long)hi);
        unsigned char tmp[16];
        DWORD got = 99;
        CHECK(InternetReadFile(r, tmp, sizeof(tmp), &got) && got == 0, "read past 4GiB EOF got=%lu", (unsigned long)got);

        hi = 0;
        SetLastError(0xdead);
        lo = InternetSetFilePointer(r, (LONG)0xFFFFFFFFu, &hi, FILE_BEGIN, 0);
        CHECK(lo == INVALID_SET_FILE_POINTER && hi == 0 && GetLastError() == ERROR_SUCCESS, "0xFFFFFFFF with high=0 GLE=0 lo=0x%lx hi=%ld", (unsigned long)lo, (long)hi);

        hi = 0;
        SetLastError(0xdead);
        lo = InternetSetFilePointer(r, 6, &hi, FILE_BEGIN, 0);
        CHECK(lo == 6 && hi == 0 && GetLastError() == ERROR_SUCCESS, "seek 6 with high");
        got = read_exact(r, tmp, 5);
        CHECK(got == 5 && memcmp(tmp, "world", 5) == 0, "read world after 64-bit seek");

        /* Negative seeks -> ERROR_NEGATIVE_SEEK (131) */
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, -1, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK, "FILE_BEGIN -1");
        hi = -1;
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, -1, &hi, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK, "64-bit FILE_BEGIN -1");
        CHECK(InternetSetFilePointer(r, 0, NULL, FILE_BEGIN, 0) == 0, "reset to 0");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, -1, NULL, FILE_CURRENT, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK, "FILE_CURRENT -1 at 0");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(r, -100, NULL, FILE_END, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK, "FILE_END -100 on 11B");
        InternetCloseHandle(r);

        /* INTERNET_FLAG_NO_CACHE_WRITE -> ERROR_INTERNET_INVALID_OPERATION (12016) */
        HINTERNET nc = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE, 0);
        CHECK(nc && HttpSendRequestA(nc, NULL, 0, NULL, 0), "NO_CACHE_WRITE send");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(nc, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "NO_CACHE_WRITE seek");
        InternetCloseHandle(nc);

        /* Re-send on same handle resets spool & seek_pos = 0 */
        HINTERNET rs = HttpOpenRequestA(c, "GET", "/resend", NULL, NULL, NULL, 0, 0);
        CHECK(rs && HttpSendRequestA(rs, NULL, 0, NULL, 0), "resend #1");
        unsigned char rb[32];
        got = read_exact(rs, rb, 32);
        CHECK(got == 10 && memcmp(rb, "FIRST-BODY", 10) == 0, "resend #1 body");
        CHECK(InternetSetFilePointer(rs, 5, NULL, FILE_BEGIN, 0) == 5, "resend #1 seek 5");

        CHECK(HttpSendRequestA(rs, NULL, 0, NULL, 0), "resend #2");
        CHECK(InternetSetFilePointer(rs, 0, NULL, FILE_CURRENT, 0) == 0 && GetLastError() == ERROR_SUCCESS, "resend #2 seek_pos reset");
        CHECK(InternetSetFilePointer(rs, 0, NULL, FILE_END, 0) == 18 && GetLastError() == ERROR_SUCCESS, "resend #2 FILE_END=18");
        CHECK(InternetSetFilePointer(rs, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "resend #2 FILE_BEGIN=0");
        got = read_exact(rs, rb, 32);
        CHECK(got == 18 && memcmp(rb, "SECOND-BODY-LONGER", 18) == 0, "resend #2 body got=%lu", (unsigned long)got);
        InternetCloseHandle(rs);

        /* HEAD & 204 FILE_END == 0 + ERROR_ARITHMETIC_OVERFLOW when high==NULL above 4 GiB */
        HINTERNET hd = HttpOpenRequestA(c, "HEAD", "/head", NULL, NULL, NULL, 0, 0);
        CHECK(hd && HttpSendRequestA(hd, NULL, 0, NULL, 0), "HEAD /head");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(hd, 0, NULL, FILE_END, 0) == 0 && GetLastError() == ERROR_SUCCESS, "HEAD FILE_END==0");
        InternetCloseHandle(hd);

        HINTERNET nc204 = HttpOpenRequestA(c, "GET", "/nocontent", NULL, NULL, NULL, 0, 0);
        CHECK(nc204 && HttpSendRequestA(nc204, NULL, 0, NULL, 0), "GET /nocontent");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(nc204, 0, NULL, FILE_END, 0) == 0 && GetLastError() == ERROR_SUCCESS, "204 FILE_END==0");
        InternetCloseHandle(nc204);

        HINTERNET ov = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, 0, 0);
        CHECK(ov && HttpSendRequestA(ov, NULL, 0, NULL, 0), "GET /hello overflow");
        hi = 1;
        CHECK(InternetSetFilePointer(ov, 0, &hi, FILE_BEGIN, 0) == 0 && hi == 1 && GetLastError() == ERROR_SUCCESS, "seek to 4GiB");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(ov, 0, NULL, FILE_CURRENT, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_ARITHMETIC_OVERFLOW,
            "high==NULL above 4GiB -> ERROR_ARITHMETIC_OVERFLOW");
        InternetCloseHandle(ov);

        InternetCloseHandle(c);
    }

    /* 7. R1-F1 regression: SuspendThread + ResumeThread on a thread blocked in spooled InternetReadFile */
    {
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/susp", (unsigned)port);
        HINTERNET h = InternetOpenUrlA(ses, url, NULL, 0, 0, 0);
        CHECK(h != NULL, "InternetOpenUrlA /susp");
        if (h) {
            struct SuspReadCtx sctx;
            memset(&sctx, 0, sizeof(sctx));
            sctx.h = h;
            sctx.entered = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, susp_reader_thread, &sctx, 0, NULL);
            CHECK(th != NULL && sctx.entered != NULL, "CreateThread susp_reader");
            if (th && sctx.entered) {
                WaitForSingleObject(sctx.entered, 2000);
                Sleep(60); /* allow reader thread to block inside tt_http_read */
                DWORD t0 = GetTickCount();
                DWORD prev = SuspendThread(th);
                DWORD elapsed = GetTickCount() - t0;
                CHECK(prev != (DWORD)-1 && elapsed < 1000, "SuspendThread prompt prev=%lu elapsed=%lu", (unsigned long)prev, (unsigned long)elapsed);
                if (prev != (DWORD)-1) {
                    DWORD res = ResumeThread(th);
                    CHECK(res != (DWORD)-1, "ResumeThread");
                }
                SetEvent(g_susp_go);
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "susp_reader finished");
                CHECK(sctx.ok && sctx.got == 200 && verify_pattern(sctx.buf, 200, 0, 71u),
                    "susp_reader payload ok=%d got=%lu", (int)sctx.ok, (unsigned long)sctx.got);
                CloseHandle(th);
            }
            if (sctx.entered) CloseHandle(sctx.entered);
            InternetCloseHandle(h);
        }
    }

    /* 8. R1-F2 regression: Async session seek/rewind + InternetReadFile / InternetReadFileExA(IRF_NO_WAIT) + close */
    {
        HINTERNET ases = InternetOpenA("P4StoryAsync/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
        CHECK(ases != NULL, "InternetOpenA ASYNC");
        if (ases) {
            InternetSetStatusCallbackA(ases, async_cb);
            struct AsyncCtx ac;
            ac.done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            ac.closed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            ac.res = 0; ac.err = 0;

            HINTERNET ac_conn = InternetConnectA(ases, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&ac);
            CHECK(ac_conn != NULL, "async InternetConnectA");
            HINTERNET ar = HttpOpenRequestA(ac_conn, "GET", "/patch.zip", NULL, NULL, NULL, 0, (DWORD_PTR)&ac);
            CHECK(ar != NULL, "async HttpOpenRequestA");
            if (ar) {
                BOOL sr = HttpSendRequestA(ar, NULL, 0, NULL, 0);
                if (!sr && GetLastError() == ERROR_IO_PENDING) {
                    CHECK(WaitForSingleObject(ac.done_ev, 3000) == WAIT_OBJECT_0 && ac.res != 0 && ac.err == 0,
                        "async send complete res=%lu err=%lu", (unsigned long)ac.res, (unsigned long)ac.err);
                } else {
                    CHECK(sr, "async send sync");
                }
                CHECK(InternetSetFilePointer(ar, 0, NULL, FILE_END, 0) == 9640 && GetLastError() == ERROR_SUCCESS, "async FILE_END");
                CHECK(InternetSetFilePointer(ar, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "async FILE_BEGIN");

                unsigned char *abuf = (unsigned char *)malloc(9640);
                if (abuf) {
                    DWORD total = 0;
                    while (total < 9640) {
                        DWORD got = 0;
                        BOOL ok = InternetReadFile(ar, abuf + total, 9640 - total, &got);
                        if (!ok && GetLastError() == ERROR_IO_PENDING) {
                            CHECK(WaitForSingleObject(ac.done_ev, 3000) == WAIT_OBJECT_0 && ac.err == 0, "async read wait");
                        } else if (!ok) {
                            CHECK(0, "async read failed");
                            break;
                        }
                        if (got == 0) break;
                        total += got;
                    }
                    CHECK(total == 9640 && verify_pattern(abuf, 9640, 0, 0), "async full read total=%lu", (unsigned long)total);

                    /* Rewind and test spooled fast-path InternetReadFile + InternetReadFileExA(IRF_NO_WAIT) */
                    CHECK(InternetSetFilePointer(ar, 100, NULL, FILE_BEGIN, 0) == 100 && GetLastError() == ERROR_SUCCESS, "async rewind 100");
                    DWORD got_fast = 0;
                    CHECK(InternetReadFile(ar, abuf, 256, &got_fast) && got_fast == 256 && verify_pattern(abuf, 256, 100, 0),
                        "async fast-path InternetReadFile got=%lu", (unsigned long)got_fast);

                    INTERNET_BUFFERSA ib;
                    memset(&ib, 0, sizeof(ib));
                    ib.dwStructSize = sizeof(ib);
                    ib.lpvBuffer = abuf;
                    ib.dwBufferLength = 128;
                    CHECK(InternetReadFileExA(ar, &ib, IRF_NO_WAIT, 0) && ib.dwBufferLength == 128 && verify_pattern(abuf, 128, 356, 0),
                        "async IRF_NO_WAIT fast-path got=%lu", (unsigned long)ib.dwBufferLength);
                    free(abuf);
                }
                CHECK(InternetCloseHandle(ar), "async close req");
                CHECK(WaitForSingleObject(ac.closed_ev, 3000) == WAIT_OBJECT_0, "async HANDLE_CLOSING");
            }
            if (ac_conn) InternetCloseHandle(ac_conn);
            CloseHandle(ac.done_ev);
            CloseHandle(ac.closed_ev);
            InternetCloseHandle(ases);
        }
    }

    InternetCloseHandle(ses);

    InterlockedExchange(&g_stop_srv, 1);
    closesocket(g_listen_sock);
    WaitForSingleObject(srv, 3000);
    CloseHandle(srv);
    CloseHandle(g_slow_go);
    CloseHandle(g_susp_go);
    WSACleanup();

    if (g_fails) {
        printf("TEST_P4STORY_WININET_SEEK_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P4STORY_WININET_SEEK_1440 OK\n");
    return 0;
}
