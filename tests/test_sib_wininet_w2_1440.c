/*
 * Focused regression tests for WinINet sibling wave 2 (w1440-sib-wininet-w2):
 *  - P0 #1: K_FTP_FILE seekable spool & InternetSetFilePointer (BEGIN/CURRENT/END, rewind, NO_CACHE_WRITE, write reject)
 *  - P0 #2: INTERNET_OPTION_DATAFILE_NAME (33) real URL cache backing file (HTTP + FTP, NO_CACHE_WRITE -> 12028)
 *           + InternetLockRequestFile/UnlockRequestFile cache lock_count pinning across Delete/FreeUrlCacheSpace
 *  - P1 #2: g_resolved_hosts unbounded (>256 distinct hosts stay cached)
 *  - P1 #5: FTP control line >64 KiB & multiline reply >128 KiB
 *  - P1 #6: FtpGetFileSize 150 "(N bytes)" fallback when server omits RFC 3659 SIZE
 *  - P1 #9: Fixed string caps removed (FTP command >8 KiB, cache URL >8 KiB, wire URL >32 KiB, ext URL >8 KiB, IE3 cmd >4 KiB)
 *  - P1 #10: InternetErrorDlg NO_UI preservation & interactive 401/cookie paths
 *  - P2 #1: InternetCreateUrlA/W ICU_ESCAPE non-ASCII percent-encoding
 *  - P2 #4: FreeUrlCacheSpace container prefix filter + UrlCacheFreeGlobalSpace entry-type filter
 *  - S133-OPEN-4: InternetSetOptionW/A Win11 26100 validation (timeout cb=0 -> 87, USER_AGENT on req -> 12018, HTTP_DECODING cb=2 -> 12010)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); } \
} while (0)

#ifndef INTERNET_OPTION_DATAFILE_NAME
#define INTERNET_OPTION_DATAFILE_NAME 33
#endif
#ifndef INTERNET_OPTION_HTTP_DECODING
#define INTERNET_OPTION_HTTP_DECODING 65
#endif
#ifndef ERROR_HTTP_COOKIE_NEEDS_CONFIRMATION
#define ERROR_HTTP_COOKIE_NEEDS_CONFIRMATION 12161
#endif
#ifndef ERROR_HTTP_COOKIE_DECLINED
#define ERROR_HTTP_COOKIE_DECLINED 12162
#endif

static BOOL send_all_sock(SOCKET s, const char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, buf + off, len - off, 0);
        if (n <= 0) return FALSE;
        off += n;
    }
    return TRUE;
}

static BOOL send_str_sock(SOCKET s, const char *str)
{
    return send_all_sock(s, str, (int)strlen(str));
}

/* ============================================================================
 * 1. Loopback FTP server:
 *    - Mode 0: normal banner, supports SIZE on "sized.bin", rejects SIZE (502)
 *              on "nosize150.bin" (sends 150 ... (N bytes)) and "nosize_plain.bin"
 *              (sends 150 without size hint), accepts STOR and long NOOP.
 *    - Mode 1: sends >140 KiB multiline 220 banner with a >70 KiB single line!
 * ============================================================================ */
static const char k_ftp_sized_body[]   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#";
static const char k_ftp_150_body[]     = "FTP_150_SIZE_HINT_PAYLOAD_42_BYTES_EXACT!!";
static const char k_ftp_plain_body[]   = "FTP_NO_SIZE_AT_ALL_STREAM_EOF_LEN";

struct FtpSrv {
    SOCKET ls;
    WORD port;
    int mode;
    volatile LONG stop;
    volatile LONG long_noop_len;
};

static DWORD WINAPI ftp_srv_thread(LPVOID arg)
{
    struct FtpSrv *st = (struct FtpSrv *)arg;
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (InterlockedCompareExchange(&st->stop, 0, 0)) break;
        if (sel <= 0) continue;
        SOCKET cs = accept(st->ls, NULL, NULL);
        if (cs == INVALID_SOCKET) break;

        if (st->mode == 1) {
            /* >140 KiB multiline banner including >70 KiB single control lines + 3000 lines (O(N) check) */
            size_t line_len = 70000;
            char *big = (char *)malloc(line_len + 16);
            if (big) {
                memcpy(big, "220-", 4);
                memset(big + 4, 'B', line_len);
                memcpy(big + 4 + line_len, "\r\n", 2);
                send_all_sock(cs, big, (int)(line_len + 6));
                memcpy(big, "220-", 4);
                memset(big + 4, 'C', line_len);
                memcpy(big + 4 + line_len, "\r\n", 2);
                send_all_sock(cs, big, (int)(line_len + 6));
                free(big);
            }
            const char *mline = "220-multiline banner line padding 0123456789abcdef\r\n";
            int mlen = (int)strlen(mline);
            for (int i = 0; i < 3000; i++)
                if (!send_all_sock(cs, mline, mlen)) break;
            send_str_sock(cs, "220 Ready after huge banner\r\n");
        } else {
            send_str_sock(cs, "220 SibW2 FTP Ready\r\n");
        }

        SOCKET pasv_ls = INVALID_SOCKET;
        size_t lcap = 16384;
        char *lbuf = (char *)malloc(lcap);
        size_t lpos = 0;

        for (;;) {
            char ch;
            int r = recv(cs, &ch, 1, 0);
            if (r <= 0) break;
            if (ch == '\r') continue;
            if (ch == '\n') {
                if (lbuf) lbuf[lpos] = '\0';
                if (!lbuf) break;
                if (_strnicmp(lbuf, "USER ", 5) == 0) {
                    send_str_sock(cs, "331 Password required\r\n");
                } else if (_strnicmp(lbuf, "PASS ", 5) == 0) {
                    send_str_sock(cs, "230 Logged in\r\n");
                } else if (_strnicmp(lbuf, "TYPE ", 5) == 0) {
                    send_str_sock(cs, "200 Type set\r\n");
                } else if (_strnicmp(lbuf, "NOOP", 4) == 0) {
                    InterlockedExchange(&st->long_noop_len, (LONG)lpos);
                    send_str_sock(cs, "200 NOOP ok\r\n");
                } else if (_strnicmp(lbuf, "QUIT", 4) == 0) {
                    send_str_sock(cs, "221 Bye\r\n");
                    break;
                } else if (_strnicmp(lbuf, "PASV", 4) == 0) {
                    if (pasv_ls != INVALID_SOCKET) closesocket(pasv_ls);
                    pasv_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    struct sockaddr_in da;
                    memset(&da, 0, sizeof da);
                    da.sin_family = AF_INET;
                    da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    bind(pasv_ls, (struct sockaddr *)&da, sizeof da);
                    listen(pasv_ls, 2);
                    int dlen = sizeof da;
                    getsockname(pasv_ls, (struct sockaddr *)&da, &dlen);
                    WORD dp = ntohs(da.sin_port);
                    char rep[128];
                    snprintf(rep, sizeof rep, "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n", dp >> 8, dp & 0xFF);
                    send_str_sock(cs, rep);
                } else if (_strnicmp(lbuf, "SIZE ", 5) == 0) {
                    const char *fn = lbuf + 5;
                    if (!strcmp(fn, "sized.bin")) {
                        char rep[64];
                        snprintf(rep, sizeof rep, "213 %u\r\n", (unsigned)(sizeof(k_ftp_sized_body) - 1));
                        send_str_sock(cs, rep);
                    } else {
                        send_str_sock(cs, "502 SIZE not implemented\r\n");
                    }
                } else if (_strnicmp(lbuf, "RETR ", 5) == 0) {
                    const char *fn = lbuf + 5;
                    const char *body = k_ftp_sized_body;
                    int blen = (int)(sizeof(k_ftp_sized_body) - 1);
                    if (!strcmp(fn, "nosize150.bin") || !strcmp(fn, "sample (v1).bin")) {
                        body = k_ftp_150_body;
                        blen = (int)(sizeof(k_ftp_150_body) - 1);
                        char rep[160];
                        snprintf(rep, sizeof rep, "150 Opening BINARY mode data connection for %s (%d bytes).\r\n", fn, blen);
                        send_str_sock(cs, rep);
                    } else if (!strcmp(fn, "nosize_plain.bin")) {
                        body = k_ftp_plain_body;
                        blen = (int)(sizeof(k_ftp_plain_body) - 1);
                        send_str_sock(cs, "150 Opening BINARY mode data connection.\r\n");
                    } else if (!strcmp(fn, "hang_lease.bin")) {
                        send_str_sock(cs, "150 Opening BINARY mode data connection.\r\n");
                        SOCKET ds = accept(pasv_ls, NULL, NULL);
                        if (ds != INVALID_SOCKET) {
                            /* Hold open until client closes handle */
                            char tmp_b[8];
                            while (recv(ds, tmp_b, sizeof tmp_b, 0) > 0) {}
                            closesocket(ds);
                        }
                        send_str_sock(cs, "426 Transfer aborted\r\n");
                        lpos = 0;
                        continue;
                    } else {
                        send_str_sock(cs, "150 Opening BINARY mode data connection.\r\n");
                    }
                    SOCKET ds = accept(pasv_ls, NULL, NULL);
                    if (ds != INVALID_SOCKET) {
                        send_all_sock(ds, body, blen);
                        closesocket(ds);
                    }
                    send_str_sock(cs, "226 Transfer complete\r\n");
                } else if (_strnicmp(lbuf, "STOR ", 5) == 0) {
                    send_str_sock(cs, "150 Ok to send data\r\n");
                    SOCKET ds = accept(pasv_ls, NULL, NULL);
                    if (ds != INVALID_SOCKET) {
                        char sink[256];
                        while (recv(ds, sink, sizeof sink, 0) > 0) {}
                        closesocket(ds);
                    }
                    send_str_sock(cs, "226 Store complete\r\n");
                } else {
                    send_str_sock(cs, "200 OK\r\n");
                }
                lpos = 0;
            } else {
                if (lpos + 2 >= lcap) {
                    size_t ncap = lcap * 2;
                    char *nb = (char *)realloc(lbuf, ncap);
                    if (!nb) break;
                    lbuf = nb;
                    lcap = ncap;
                }
                lbuf[lpos++] = ch;
            }
        }
        free(lbuf);
        if (pasv_ls != INVALID_SOCKET) closesocket(pasv_ls);
        closesocket(cs);
    }
    return 0;
}

static BOOL start_ftp_srv(struct FtpSrv *st, int mode, HANDLE *th_out)
{
    memset(st, 0, sizeof *st);
    st->mode = mode;
    st->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (st->ls == INVALID_SOCKET) return FALSE;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(st->ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(st->ls, 8) != 0) {
        closesocket(st->ls);
        return FALSE;
    }
    int sl = sizeof sa;
    getsockname(st->ls, (struct sockaddr *)&sa, &sl);
    st->port = ntohs(sa.sin_port);
    *th_out = CreateThread(NULL, 0, ftp_srv_thread, st, 0, NULL);
    return *th_out != NULL;
}

static void stop_ftp_srv(struct FtpSrv *st, HANDLE th)
{
    InterlockedExchange(&st->stop, 1);
    closesocket(st->ls);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
}

/* ============================================================================
 * 2. Loopback HTTP server (bound to INADDR_ANY so 127.0.0.1..127.0.1.30 work!)
 * ============================================================================ */
static const char k_http_body[] = "DATAFILE_HTTP_PAYLOAD_VERIFY_1440_OK!";

struct HttpSrv {
    SOCKET ls;
    WORD port;
    volatile LONG stop;
};

static DWORD WINAPI http_srv_thread(LPVOID arg)
{
    struct HttpSrv *st = (struct HttpSrv *)arg;
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (InterlockedCompareExchange(&st->stop, 0, 0)) break;
        if (sel <= 0) continue;
        SOCKET cs = accept(st->ls, NULL, NULL);
        if (cs == INVALID_SOCKET) break;

        char req[2048];
        int got = 0;
        while (got < (int)sizeof(req) - 1) {
            int r = recv(cs, req + got, (int)sizeof(req) - 1 - got, 0);
            if (r <= 0) break;
            got += r;
            req[got] = '\0';
            if (strstr(req, "\r\n\r\n")) break;
        }
        if (got > 0) {
            char resp[512];
            if (strstr(req, "GET /auth401 ")) {
                int n = snprintf(resp, sizeof resp,
                    "HTTP/1.1 401 Unauthorized\r\n"
                    "WWW-Authenticate: Basic realm=\"test\"\r\n"
                    "Content-Length: 4\r\n"
                    "Connection: close\r\n\r\nauth");
                send_all_sock(cs, resp, n);
            } else if (strstr(req, "GET /ping ")) {
                int n = snprintf(resp, sizeof resp,
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\nok");
                send_all_sock(cs, resp, n);
            } else {
                int blen = (int)(sizeof(k_http_body) - 1);
                int n = snprintf(resp, sizeof resp,
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Length: %d\r\n"
                    "Connection: close\r\n\r\n%s",
                    blen, k_http_body);
                send_all_sock(cs, resp, n);
            }
        }
        closesocket(cs);
    }
    return 0;
}

static BOOL read_entire_win_file(const WCHAR *path, char *out, DWORD cap, DWORD *out_len)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(f, out, cap, &rd, NULL);
    CloseHandle(f);
    if (ok && out_len) *out_len = rd;
    return ok;
}

/* ============================================================================
 * Tests
 * ============================================================================ */
static DWORD WINAPI ftp_concurrent_read_thread(LPVOID arg)
{
    struct { HINTERNET fh; BOOL ok; DWORD err; } *p = (void *)arg;
    char buf[32];
    DWORD got = 0;
    SetLastError(0);
    p->ok = InternetReadFile(p->fh, buf, sizeof buf, &got);
    p->err = GetLastError();
    return 0;
}

static void test_ftp_seek_size_and_caps(HINTERNET ses)
{
    struct FtpSrv srv;
    HANDLE th = NULL;
    CHECK(start_ftp_srv(&srv, 0, &th), "start FTP server mode 0");
    if (!th) return;

    HINTERNET fc = InternetConnectA(ses, "127.0.0.1", srv.port, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    CHECK(fc != NULL, "FTP connect");
    if (fc) {
        /* P0 #1: K_FTP_FILE seek (FILE_END, FILE_BEGIN, FILE_CURRENT, rewind, InternetReadFileEx, InternetQueryDataAvailable) */
        HINTERNET fh = FtpOpenFileA(fc, "sized.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fh != NULL, "FtpOpenFile sized.bin");
        if (fh) {
            DWORD full_len = (DWORD)(sizeof(k_ftp_sized_body) - 1);
            SetLastError(0x1234);
            DWORD end_pos = InternetSetFilePointer(fh, 0, NULL, FILE_END, 0);
            CHECK(end_pos == full_len && GetLastError() == ERROR_SUCCESS,
                  "FTP FILE_END pos=%lu want=%lu", (unsigned long)end_pos, (unsigned long)full_len);

            DWORD p10 = InternetSetFilePointer(fh, 10, NULL, FILE_BEGIN, 0);
            CHECK(p10 == 10 && GetLastError() == ERROR_SUCCESS, "FTP FILE_BEGIN 10 got=%lu", (unsigned long)p10);
            char buf[128] = { 0 };
            DWORD got = 0;
            CHECK(InternetReadFile(fh, buf, 10, &got) && got == 10 && memcmp(buf, k_ftp_sized_body + 10, 10) == 0,
                  "FTP read at 10 got=%lu", (unsigned long)got);

            DWORD p15 = InternetSetFilePointer(fh, -5, NULL, FILE_CURRENT, 0);
            CHECK(p15 == 15 && GetLastError() == ERROR_SUCCESS, "FTP FILE_CURRENT -5 -> 15 got=%lu", (unsigned long)p15);
            memset(buf, 0, sizeof buf);
            CHECK(InternetReadFile(fh, buf, 8, &got) && got == 8 && memcmp(buf, k_ftp_sized_body + 15, 8) == 0,
                  "FTP read after rewind got=%lu", (unsigned long)got);

            DWORD tail_pos = InternetSetFilePointer(fh, -8, NULL, FILE_END, 0);
            CHECK(tail_pos == full_len - 8 && GetLastError() == ERROR_SUCCESS, "FTP FILE_END -8 pos=%lu", (unsigned long)tail_pos);
            memset(buf, 0, sizeof buf);
            CHECK(InternetReadFile(fh, buf, 32, &got) && got == 8 && memcmp(buf, k_ftp_sized_body + full_len - 8, 8) == 0,
                  "FTP read tail got=%lu", (unsigned long)got);

            /* Rewind to 0 -> InternetQueryDataAvailable + InternetReadFileExA */
            CHECK(InternetSetFilePointer(fh, 0, NULL, FILE_BEGIN, 0) == 0, "FTP rewind to 0");
            DWORD avail = 0;
            CHECK(InternetQueryDataAvailable(fh, &avail, 0, 0) && avail == full_len,
                  "FTP QueryDataAvailable after rewind=%lu want=%lu", (unsigned long)avail, (unsigned long)full_len);
            INTERNET_BUFFERSA ib;
            memset(&ib, 0, sizeof ib);
            ib.dwStructSize = sizeof ib;
            memset(buf, 0, sizeof buf);
            ib.lpvBuffer = buf;
            ib.dwBufferLength = sizeof buf;
            CHECK(InternetReadFileExA(fh, &ib, 0, 0) && ib.dwBufferLength == full_len &&
                  memcmp(buf, k_ftp_sized_body, full_len) == 0,
                  "FTP ReadFileExA after rewind len=%lu", (unsigned long)ib.dwBufferLength);

            /* Negative seek -> ERROR_NEGATIVE_SEEK */
            CHECK(InternetSetFilePointer(fh, -1, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER &&
                  GetLastError() == ERROR_NEGATIVE_SEEK, "FTP negative seek");

            /* P0 #2: INTERNET_OPTION_DATAFILE_NAME on K_FTP_FILE */
            WCHAR df[MAX_PATH] = { 0 };
            DWORD dflen = sizeof df;
            CHECK(InternetQueryOptionW(fh, INTERNET_OPTION_DATAFILE_NAME, df, &dflen) && df[0] != 0,
                  "FTP DATAFILE_NAME ok path='%ls'", df);
            char fbuf[128] = { 0 };
            DWORD flen = 0;
            CHECK(read_entire_win_file(df, fbuf, sizeof fbuf, &flen) && flen == full_len &&
                  memcmp(fbuf, k_ftp_sized_body, full_len) == 0,
                  "FTP datafile content matches flen=%lu", (unsigned long)flen);

            InternetCloseHandle(fh);
        }

        /* P0 #1 + P0 #2: NO_CACHE_WRITE FTP handle rejects seek & DATAFILE_NAME */
        HINTERNET fnc = FtpOpenFileA(fc, "sized.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        CHECK(fnc != NULL, "FtpOpenFile NO_CACHE_WRITE");
        if (fnc) {
            CHECK(InternetSetFilePointer(fnc, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER &&
                  GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "FTP NO_CACHE_WRITE seek rejected");
            WCHAR df[MAX_PATH] = { 0 };
            DWORD dflen = sizeof df;
            CHECK(!InternetQueryOptionW(fnc, INTERNET_OPTION_DATAFILE_NAME, df, &dflen) &&
                  GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "FTP NO_CACHE_WRITE DATAFILE_NAME -> 12028");
            InternetCloseHandle(fnc);
        }

        /* P0 #1: write-mode FTP handle rejects seek cleanly */
        HINTERNET fw = FtpOpenFileA(fc, "up.bin", GENERIC_WRITE, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fw != NULL, "FtpOpenFile GENERIC_WRITE");
        if (fw) {
            CHECK(InternetSetFilePointer(fw, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER &&
                  GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "FTP write-mode seek rejected");
            WCHAR df[MAX_PATH] = { 0 };
            DWORD dflen = sizeof df;
            CHECK(!InternetQueryOptionW(fw, INTERNET_OPTION_DATAFILE_NAME, df, &dflen) &&
                  GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "FTP write-mode DATAFILE_NAME -> 12028");
            InternetCloseHandle(fw);
        }

        /* P1 #6: FtpGetFileSize fallback from 150 "(N bytes)" when SIZE returns 502 */
        HINTERNET f150 = FtpOpenFileA(fc, "sample (v1).bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(f150 != NULL, "FtpOpenFile sample (v1).bin (no SIZE)");
        if (f150) {
            DWORD hi = 77;
            DWORD lo = FtpGetFileSize(f150, &hi);
            DWORD want = (DWORD)(sizeof(k_ftp_150_body) - 1);
            CHECK(lo == want && hi == 0, "FtpGetFileSize 150 fallback lo=%lu hi=%lu want=%lu",
                  (unsigned long)lo, (unsigned long)hi, (unsigned long)want);
            CHECK(InternetSetFilePointer(f150, 0, NULL, FILE_END, 0) == want, "FTP 150 FILE_END == %lu", (unsigned long)want);
            InternetCloseHandle(f150);
        }

        /* P0 #1 + P1 #6: FTP file with neither SIZE nor 150 hint -> FILE_END drains to EOF! */
        HINTERNET fplain = FtpOpenFileA(fc, "nosize_plain.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fplain != NULL, "FtpOpenFile nosize_plain.bin");
        if (fplain) {
            DWORD hi = 0;
            CHECK(FtpGetFileSize(fplain, &hi) == (DWORD)-1 && GetLastError() == ERROR_INTERNET_INVALID_OPERATION,
                  "FtpGetFileSize unknown size");
            DWORD want = (DWORD)(sizeof(k_ftp_plain_body) - 1);
            CHECK(InternetSetFilePointer(fplain, 0, NULL, FILE_END, 0) == want, "FTP unknown-size FILE_END drains to %lu", (unsigned long)want);
            CHECK(InternetSetFilePointer(fplain, 0, NULL, FILE_BEGIN, 0) == 0, "FTP unknown-size rewind");
            char buf[64] = { 0 };
            DWORD got = 0;
            CHECK(InternetReadFile(fplain, buf, sizeof buf, &got) && got == want && memcmp(buf, k_ftp_plain_body, want) == 0,
                  "FTP unknown-size read after drain got=%lu", (unsigned long)got);
            InternetCloseHandle(fplain);
        }

        /* P1 #9: FtpCommandA >8192 bytes succeeds (no 8192 cap) */
        size_t cmd_len = 9000;
        char *long_cmd = (char *)malloc(cmd_len + 1);
        if (long_cmd) {
            memcpy(long_cmd, "NOOP ", 5);
            memset(long_cmd + 5, 'X', cmd_len - 5);
            long_cmd[cmd_len] = '\0';
            CHECK(FtpCommandA(fc, FALSE, FTP_TRANSFER_TYPE_ASCII, long_cmd, 0, NULL) &&
                  (size_t)InterlockedCompareExchange(&srv.long_noop_len, 0, 0) == cmd_len,
                  "FtpCommandA 9000B succeeded srv_len=%ld", (long)srv.long_noop_len);
            free(long_cmd);
        }

        /* R1 #3: Concurrent FTP readers waiting on spool_lease when handle closes -> ERROR_FTP_DROPPED */
        HINTERNET fhang = FtpOpenFileA(fc, "hang_lease.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fhang != NULL, "FtpOpenFile hang_lease.bin");
        if (fhang) {
            struct { HINTERNET fh; BOOL ok; DWORD err; } r1 = { fhang, TRUE, 0 }, r2 = { fhang, TRUE, 0 };
            HANDLE t1 = CreateThread(NULL, 0, ftp_concurrent_read_thread, &r1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, ftp_concurrent_read_thread, &r2, 0, NULL);
            Sleep(80);
            CHECK(InternetCloseHandle(fhang), "Close hang_lease.bin with 2 readers");
            if (t1) { WaitForSingleObject(t1, 3000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 3000); CloseHandle(t2); }
            CHECK(!r1.ok && r1.err == ERROR_FTP_DROPPED, "concurrent FTP reader 1 err=%lu", (unsigned long)r1.err);
            CHECK(!r2.ok && r2.err == ERROR_FTP_DROPPED, "concurrent FTP reader 2 err=%lu", (unsigned long)r2.err);
        }

        InternetCloseHandle(fc);
    }
    stop_ftp_srv(&srv, th);

    /* P1 #5: FTP multiline banner >128 KiB with >64 KiB single control lines */
    struct FtpSrv big_srv;
    HANDLE bth = NULL;
    CHECK(start_ftp_srv(&big_srv, 1, &bth), "start FTP server mode 1 (huge banner)");
    if (bth) {
        HINTERNET bc = InternetConnectA(ses, "127.0.0.1", big_srv.port, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
        CHECK(bc != NULL, "FTP connect huge >140KiB banner / >70KiB lines");
        if (bc) InternetCloseHandle(bc);
        stop_ftp_srv(&big_srv, bth);
    }
}

static void test_http_datafile_lock_and_errordlg(HINTERNET ses, WORD port)
{
    HINTERNET hc = InternetConnectA(ses, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    CHECK(hc != NULL, "HTTP connect");
    if (!hc) return;

    /* Unsent request -> DATAFILE_NAME returns ERROR_INTERNET_ITEM_NOT_FOUND */
    HINTERNET unsent = HttpOpenRequestA(hc, "GET", "/datafile1", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(unsent != NULL, "open unsent req");
    if (unsent) {
        WCHAR df[MAX_PATH] = { 0 };
        DWORD dflen = sizeof df;
        CHECK(!InternetQueryOptionW(unsent, INTERNET_OPTION_DATAFILE_NAME, df, &dflen) &&
              GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "unsent DATAFILE_NAME -> 12028");
        InternetCloseHandle(unsent);
    }

    /* NO_CACHE_WRITE -> DATAFILE_NAME returns ERROR_INTERNET_ITEM_NOT_FOUND */
    HINTERNET nc = HttpOpenRequestA(hc, "GET", "/datafile_nc", NULL, NULL, NULL,
                                    INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    if (nc) {
        CHECK(HttpSendRequestA(nc, NULL, 0, NULL, 0), "send NO_CACHE_WRITE");
        char tmp[64]; DWORD got = 0;
        CHECK(InternetReadFile(nc, tmp, sizeof tmp, &got) && got == sizeof(k_http_body) - 1, "read NO_CACHE_WRITE");
        WCHAR df[MAX_PATH] = { 0 };
        DWORD dflen = sizeof df;
        CHECK(!InternetQueryOptionW(nc, INTERNET_OPTION_DATAFILE_NAME, df, &dflen) &&
              GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "NO_CACHE_WRITE DATAFILE_NAME -> 12028");
        InternetCloseHandle(nc);
    }

    /* Cacheable HTTP download: lock BEFORE read, query DATAFILE_NAME, read to EOF, verify file pinned across Delete + FreeUrlCacheSpace */
    HINTERNET req = HttpOpenRequestA(hc, "GET", "/datafile_pinned", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(req != NULL, "open cacheable req");
    if (req) {
        CHECK(HttpSendRequestA(req, NULL, 0, NULL, 0), "send cacheable req");
        HANDLE hlock = NULL;
        CHECK(InternetLockRequestFile(req, &hlock) && hlock != NULL, "InternetLockRequestFile");

        WCHAR dfw[MAX_PATH] = { 0 };
        DWORD dflen = sizeof dfw;
        CHECK(InternetQueryOptionW(req, INTERNET_OPTION_DATAFILE_NAME, dfw, &dflen) && dfw[0] != 0,
              "HTTP DATAFILE_NAME W '%ls'", dfw);

        char dfa[MAX_PATH] = { 0 };
        DWORD dfalen = sizeof dfa;
        CHECK(InternetQueryOptionA(req, INTERNET_OPTION_DATAFILE_NAME, dfa, &dfalen) && dfa[0] != 0,
              "HTTP DATAFILE_NAME A '%s'", dfa);

        char body[128] = { 0 };
        DWORD got = 0;
        CHECK(InternetReadFile(req, body, sizeof body, &got) && got == sizeof(k_http_body) - 1 &&
              memcmp(body, k_http_body, got) == 0, "HTTP read body got=%lu", (unsigned long)got);

        /* Close request handle while keeping lock handle */
        char url_buf[128];
        snprintf(url_buf, sizeof url_buf, "http://127.0.0.1:%u/datafile_pinned", (unsigned)port);
        InternetCloseHandle(req);

        /* Verify backing file content matches downloaded body */
        char fbuf[128] = { 0 };
        DWORD flen = 0;
        CHECK(read_entire_win_file(dfw, fbuf, sizeof fbuf, &flen) && flen == sizeof(k_http_body) - 1 &&
              memcmp(fbuf, k_http_body, flen) == 0, "datafile matches downloaded body flen=%lu", (unsigned long)flen);

        /* DeleteUrlCacheEntry + FreeUrlCacheSpace MUST NOT delete locked file! */
        DeleteUrlCacheEntryA(url_buf);
        HMODULE hwi = GetModuleHandleA("wininet.dll");
        typedef BOOL (WINAPI *pfnFreeSpaceW)(LPCWSTR, DWORD, DWORD);
        pfnFreeSpaceW pFreeW = (pfnFreeSpaceW)(void *)GetProcAddress(hwi, "FreeUrlCacheSpaceW");
        if (pFreeW) pFreeW(NULL, 100, 0);

        memset(fbuf, 0, sizeof fbuf);
        flen = 0;
        CHECK(read_entire_win_file(dfw, fbuf, sizeof fbuf, &flen) && flen == sizeof(k_http_body) - 1 &&
              memcmp(fbuf, k_http_body, flen) == 0, "locked datafile survives Delete + FreeUrlCacheSpace");

        /* Unlocking releases lock_count and cleans up the pending-delete file */
        CHECK(InternetUnlockRequestFile(hlock), "InternetUnlockRequestFile");
        CHECK(GetFileAttributesW(dfw) == INVALID_FILE_ATTRIBUTES, "unlocked pending-delete datafile cleaned up");
    }

    /* P1 #10: InternetErrorDlg 401 & cookie NO_UI + interactive 401 */
    HINTERNET r401 = HttpOpenRequestA(hc, "GET", "/auth401", NULL, NULL, NULL, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    if (r401 && HttpSendRequestA(r401, NULL, 0, NULL, 0)) {
        CHECK(InternetErrorDlg(NULL, r401, ERROR_SUCCESS,
                               FLAGS_ERROR_UI_FLAGS_NO_UI | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_SUCCESS,
              "ErrorDlg 401 NO_UI filtered == 0");
        CHECK(InternetErrorDlg(NULL, r401, ERROR_HTTP_COOKIE_NEEDS_CONFIRMATION,
                               FLAGS_ERROR_UI_FLAGS_NO_UI, NULL) == ERROR_HTTP_COOKIE_DECLINED,
              "ErrorDlg cookie NO_UI == DECLINED");
        HWND dummy = CreateWindowExA(0, "STATIC", "", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        if (dummy) {
            DWORD rc = InternetErrorDlg(dummy, r401, ERROR_INTERNET_INCORRECT_PASSWORD, 0, NULL);
            CHECK(rc == ERROR_CANCELLED && GetLastError() == ERROR_SUCCESS,
                  "ErrorDlg interactive 401 via CredUI rc=%lu", (unsigned long)rc);
            DestroyWindow(dummy);
        }
        InternetCloseHandle(r401);
    }

    InternetCloseHandle(hc);
}

static volatile LONG g_resolving_count = 0;
static void CALLBACK resolve_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (status == INTERNET_STATUS_RESOLVING_NAME)
        InterlockedIncrement(&g_resolving_count);
}

static void test_resolved_hosts_unbounded(WORD port)
{
    HINTERNET s = InternetOpenA("SibW2Res/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(s != NULL, "open session for resolved_hosts");
    if (!s) return;
    InternetSetStatusCallbackA(s, resolve_cb);

    /* Contact 270 distinct loopback IPs (127.0.0.1 .. 127.0.1.14) > old 256 cap */
    char host[32];
    for (int i = 1; i <= 270; i++) {
        snprintf(host, sizeof host, "127.0.%d.%d", i / 255, (i % 255) + 1);
        HINTERNET c = InternetConnectA(s, host, port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
        if (c) {
            HINTERNET r = HttpOpenRequestA(c, "GET", "/ping", NULL, NULL, NULL,
                                           INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 1);
            if (r) {
                HttpSendRequestA(r, NULL, 0, NULL, 0);
                InternetCloseHandle(r);
            }
            InternetCloseHandle(c);
        }
    }
    /* Re-request host #270: must NOT fire RESOLVING_NAME again if >256 hosts are cached! */
    LONG before = InterlockedCompareExchange(&g_resolving_count, 0, 0);
    snprintf(host, sizeof host, "127.0.%d.%d", 270 / 255, (270 % 255) + 1);
    HINTERNET c2 = InternetConnectA(s, host, port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
    CHECK(c2 != NULL, "connect host #270 again");
    if (c2) {
        HINTERNET r2 = HttpOpenRequestA(c2, "GET", "/ping", NULL, NULL, NULL,
                                        INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 1);
        CHECK(r2 && HttpSendRequestA(r2, NULL, 0, NULL, 0), "send host #270 again");
        if (r2) InternetCloseHandle(r2);
        InternetCloseHandle(c2);
    }
    LONG after = InterlockedCompareExchange(&g_resolving_count, 0, 0);
    CHECK(after == before, "g_resolved_hosts cached host #270 (before=%ld after=%ld)", (long)before, (long)after);
    InternetCloseHandle(s);
}

static void test_icu_escape_and_cache_filters_and_caps(void)
{
    /* P2 #1: InternetCreateUrlA/W ICU_ESCAPE non-ASCII */
    {
        URL_COMPONENTSA uca;
        memset(&uca, 0, sizeof uca);
        uca.dwStructSize = sizeof uca;
        uca.lpszScheme = (LPSTR)"http";
        uca.lpszHostName = (LPSTR)"example.com";
        uca.nPort = 80;
        uca.lpszUrlPath = (LPSTR)"/caf\xC3\xA9/a b";
        char outA[128] = { 0 };
        DWORD lenA = sizeof outA;
        CHECK(InternetCreateUrlA(&uca, ICU_ESCAPE, outA, &lenA) &&
              strcmp(outA, "http://example.com/caf%C3%A9/a%20b") == 0,
              "InternetCreateUrlA ICU_ESCAPE non-ASCII got='%s'", outA);

        URL_COMPONENTSW ucw;
        memset(&ucw, 0, sizeof ucw);
        ucw.dwStructSize = sizeof ucw;
        ucw.lpszScheme = (LPWSTR)L"http";
        ucw.lpszHostName = (LPWSTR)L"example.com";
        ucw.nPort = 80;
        ucw.lpszUrlPath = (LPWSTR)L"/caf\x00E9/\x20AC";
        WCHAR outW[128] = { 0 };
        DWORD lenW = 128;
        CHECK(InternetCreateUrlW(&ucw, ICU_ESCAPE, outW, &lenW) &&
              wcscmp(outW, L"http://example.com/caf%C3%A9/%E2%82%AC") == 0,
              "InternetCreateUrlW ICU_ESCAPE non-ASCII len=%lu first_non_ascii=%u",
              (unsigned long)lenW, (unsigned)outW[22]);

        /* R1 #3: UTF-16 surrogate pair (U+1F600 -> %F0%9F%98%80) and lone surrogates (-> %EF%BF%BD) */
        WCHAR surr_path[] = { L'/', 0xD83D, 0xDE00, L'/', 0xD800, L'/', 0xDC00, 0 };
        ucw.lpszUrlPath = surr_path;
        lenW = 128;
        memset(outW, 0, sizeof outW);
        CHECK(InternetCreateUrlW(&ucw, ICU_ESCAPE, outW, &lenW) &&
              wcscmp(outW, L"http://example.com/%F0%9F%98%80/%EF%BF%BD/%EF%BF%BD") == 0,
              "InternetCreateUrlW ICU_ESCAPE surrogates len=%lu", (unsigned long)lenW);
    }

    /* P2 #4: FreeUrlCacheSpace container prefix filter + UrlCacheFreeGlobalSpace entry-type filter */
    {
        HMODULE hwi = GetModuleHandleA("wininet.dll");
        typedef BOOL (WINAPI *pfnCreateContW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, LPVOID, LPDWORD);
        typedef BOOL (WINAPI *pfnDeleteContW)(LPCWSTR, DWORD);
        typedef BOOL (WINAPI *pfnFreeSpaceW)(LPCWSTR, DWORD, DWORD);
        typedef DWORD (WINAPI *pfnFreeGlobal)(ULONGLONG, DWORD);
        pfnCreateContW pCreateCont = (pfnCreateContW)(void *)GetProcAddress(hwi, "CreateUrlCacheContainerW");
        pfnDeleteContW pDeleteCont = (pfnDeleteContW)(void *)GetProcAddress(hwi, "DeleteUrlCacheContainerW");
        pfnFreeSpaceW pFreeW = (pfnFreeSpaceW)(void *)GetProcAddress(hwi, "FreeUrlCacheSpaceW");
        pfnFreeGlobal pFreeGlobal = (pfnFreeGlobal)(void *)GetProcAddress(hwi, "UrlCacheFreeGlobalSpace");

        WCHAR tmp[MAX_PATH], cdir[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(cdir, MAX_PATH, L"%lssib_w2_cont", tmp);
        CreateDirectoryW(cdir, NULL);

        if (pCreateCont && pFreeW) {
            pCreateCont(L"SibW2Cont", L"sibw2:", cdir, 1024, 0, 0, NULL, NULL);
            WCHAR f1[MAX_PATH] = { 0 }, f2[MAX_PATH] = { 0 };
            FILETIME ft0 = { 0, 0 };
            CHECK(CreateUrlCacheEntryW(L"sibw2:item1", 4, L"txt", f1, 0), "CreateUrlCacheEntry sibw2");
            CHECK(CommitUrlCacheEntryW(L"sibw2:item1", f1, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL), "Commit sibw2");
            CHECK(CreateUrlCacheEntryW(L"http://keep.sibw2.test/a", 4, L"txt", f2, 0), "CreateUrlCacheEntry other");
            CHECK(CommitUrlCacheEntryW(L"http://keep.sibw2.test/a", f2, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL), "Commit other");

            CHECK(pFreeW(cdir, 100, 0), "FreeUrlCacheSpaceW(cdir, 100, 0)");
            DWORD cb = 0;
            CHECK(!GetUrlCacheEntryInfoW(L"sibw2:item1", NULL, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "FreeUrlCacheSpaceW evicted matching prefix entry");
            cb = 0;
            CHECK(!GetUrlCacheEntryInfoW(L"http://keep.sibw2.test/a", NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "FreeUrlCacheSpaceW preserved non-matching prefix entry");

            DeleteUrlCacheEntryW(L"http://keep.sibw2.test/a");
            if (pDeleteCont) pDeleteCont(L"SibW2Cont", 0);
        }
        RemoveDirectoryW(cdir);

        if (pFreeGlobal) {
            WCHAR fn[MAX_PATH] = { 0 }, fs[MAX_PATH] = { 0 };
            FILETIME ft0 = { 0, 0 };
            CHECK(CreateUrlCacheEntryW(L"http://filt.sibw2.test/norm", 4, L"txt", fn, 0), "Create norm");
            HANDLE h = CreateFileW(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "1234", 4, &wr, NULL); CloseHandle(h); }
            CHECK(CommitUrlCacheEntryW(L"http://filt.sibw2.test/norm", fn, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL), "Commit norm");

            CHECK(CreateUrlCacheEntryW(L"http://filt.sibw2.test/sticky", 4, L"txt", fs, 0), "Create sticky");
            h = CreateFileW(fs, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "5678", 4, &wr, NULL); CloseHandle(h); }
            CHECK(CommitUrlCacheEntryW(L"http://filt.sibw2.test/sticky", fs, ft0, ft0, STICKY_CACHE_ENTRY, NULL, 0, L"txt", NULL), "Commit sticky");

            CHECK(pFreeGlobal(0, STICKY_CACHE_ENTRY) == 0, "UrlCacheFreeGlobalSpace(0, STICKY_CACHE_ENTRY)");
            DWORD cb = 0;
            CHECK(!GetUrlCacheEntryInfoW(L"http://filt.sibw2.test/norm", NULL, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "UrlCacheFreeGlobalSpace evicted normal entry");
            cb = 0;
            CHECK(!GetUrlCacheEntryInfoW(L"http://filt.sibw2.test/sticky", NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "UrlCacheFreeGlobalSpace preserved STICKY entry");
            DeleteUrlCacheEntryW(L"http://filt.sibw2.test/sticky");
        }
    }

    /* P1 #9: Fixed string caps removed (safe_raw_a >8 KiB, wire URL >32 KiB, ext URL >8 KiB, IE3 cmd >4 KiB) */
    {
        HMODULE hwi = GetModuleHandleA("wininet.dll");
        /* >8192 URL in CreateUrlCacheEntryA */
        size_t ulen = 9000;
        char *lurl = (char *)malloc(ulen + 1);
        if (lurl) {
            memcpy(lurl, "http://long.sibw2.test/", 23);
            memset(lurl + 23, 'a', ulen - 27);
            memcpy(lurl + ulen - 4, ".bin", 5);
            char cf[MAX_PATH] = { 0 };
            CHECK(CreateUrlCacheEntryA(lurl, 4, "bin", cf, 0), "CreateUrlCacheEntryA >8KiB URL");
            if (cf[0]) DeleteFileA(cf);

            /* _GetFileExtensionFromUrl >8192 URL */
            typedef const char *(WINAPI *pfnGetExt)(const char *, DWORD, char *, DWORD *);
            pfnGetExt pExt = (pfnGetExt)(void *)GetProcAddress(hwi, "_GetFileExtensionFromUrl");
            if (pExt) {
                char ext[16] = { 0 };
                DWORD elen = sizeof ext;
                const char *r = pExt(lurl, 0, ext, &elen);
                CHECK(r != NULL && strcmp(ext, "bin") == 0, "_GetFileExtensionFromUrl >8KiB got='%s'", ext);
            }
            free(lurl);
        }

        /* InternetConvertUrlFromWireToWideChar >32 KiB wire URL */
        typedef DWORD (WINAPI *pfnWire)(const char *, DWORD, LPCWSTR, DWORD, DWORD, BOOL, DWORD, LPWSTR *);
        pfnWire pWire = (pfnWire)(void *)GetProcAddress(hwi, "InternetConvertUrlFromWireToWideChar");
        if (pWire) {
            size_t wlen = 40000;
            char *wire = (char *)malloc(wlen + 1);
            if (wire) {
                memcpy(wire, "http://wire.test/", 17);
                memset(wire + 17, 'w', wlen - 17);
                wire[wlen] = '\0';
                LPWSTR wout = NULL;
                DWORD rc = pWire(wire, 0, NULL, 65001, 65001, FALSE, 65001, &wout);
                CHECK(rc == 0 && wout != NULL && wcslen(wout) == wlen,
                      "InternetConvertUrlFromWireToWideChar 40KiB rc=%lu len=%u",
                      (unsigned long)rc, wout ? (unsigned)wcslen(wout) : 0u);
                if (wout) HeapFree(GetProcessHeap(), 0, wout);
                free(wire);
            }
        }

        /* DeleteIE3Cache / RunOnceUrlCache >4 KiB cmd */
        typedef DWORD (WINAPI *pfnCmd)(HWND, HINSTANCE, LPSTR, int);
        pfnCmd pRunOnce = (pfnCmd)(void *)GetProcAddress(hwi, "RunOnceUrlCache");
        if (pRunOnce) {
            char *cmd = (char *)malloc(5000);
            if (cmd) {
                memset(cmd, 'c', 4999);
                cmd[4999] = '\0';
                CHECK(pRunOnce(NULL, NULL, cmd, 0) == 0, "RunOnceUrlCache >4KiB cmd");
                free(cmd);
            }
        }
    }
}

static void test_s133_open4_set_option(HINTERNET ses, WORD port)
{
    DWORD val = 12345;
    SetLastError(0);
    CHECK(!InternetSetOptionW(ses, INTERNET_OPTION_CONNECT_TIMEOUT, &val, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "S133-OPEN-4 timeout cb=0 -> 87");
    SetLastError(0);
    CHECK(!InternetSetOptionW(ses, INTERNET_OPTION_CONNECT_TIMEOUT, &val, 2) &&
          GetLastError() == ERROR_INTERNET_BAD_OPTION_LENGTH,
          "S133-OPEN-4 timeout cb=2 -> 12010");
    SetLastError(0);
    CHECK(InternetSetOptionW(ses, INTERNET_OPTION_CONNECT_TIMEOUT, &val, sizeof val) &&
          GetLastError() == ERROR_SUCCESS,
          "S133-OPEN-4 timeout cb=4 ok");

    HINTERNET hc = InternetConnectW(ses, L"127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET hq = hc ? HttpOpenRequestW(hc, L"GET", L"/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(hq != NULL, "S133-OPEN-4 open req");
    if (hq) {
        WCHAR ua[] = L"X";
        SetLastError(0);
        CHECK(!InternetSetOptionW(hq, INTERNET_OPTION_USER_AGENT, ua, sizeof ua) &&
              GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE,
              "S133-OPEN-4 USER_AGENT on K_REQUEST -> 12018");
        SetLastError(0);
        CHECK(!InternetSetOptionA(hq, INTERNET_OPTION_USER_AGENT, "X", 2) &&
              GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE,
              "S133-OPEN-4 USER_AGENT A on K_REQUEST -> 12018");
        DWORD dec = 1;
        SetLastError(0);
        CHECK(!InternetSetOptionW(hq, INTERNET_OPTION_HTTP_DECODING, &dec, 2) &&
              GetLastError() == ERROR_INTERNET_BAD_OPTION_LENGTH,
              "S133-OPEN-4 HTTP_DECODING cb=2 -> 12010");
        SetLastError(0);
        CHECK(InternetSetOptionW(hq, INTERNET_OPTION_HTTP_DECODING, &dec, sizeof dec) &&
              GetLastError() == ERROR_SUCCESS,
              "S133-OPEN-4 HTTP_DECODING cb=4 ok");

        /* R1 #2: safe_secret long ASCII & wide passwords (>4 KiB) with WipeBuf */
        size_t plen = 5000;
        char *pw_a = (char *)malloc(plen + 1);
        WCHAR *pw_w = (WCHAR *)malloc((plen + 1) * sizeof(WCHAR));
        if (pw_a && pw_w) {
            memset(pw_a, 'P', plen); pw_a[plen] = '\0';
            for (size_t i = 0; i < plen; i++) pw_w[i] = (WCHAR)(i == 10 ? 0x00E9 : L'Q');
            pw_w[plen] = 0;
            CHECK(InternetSetOptionA(hq, INTERNET_OPTION_PASSWORD, pw_a, (DWORD)plen), "safe_secret long A pw");
            CHECK(InternetSetOptionW(hq, INTERNET_OPTION_PASSWORD, pw_w, (DWORD)plen), "safe_secret long W pw");
        }
        free(pw_a);
        free(pw_w);
        InternetCloseHandle(hq);
    }
    if (hc) InternetCloseHandle(hc);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    struct HttpSrv hsrv;
    memset(&hsrv, 0, sizeof hsrv);
    hsrv.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(hsrv.ls != INVALID_SOCKET && bind(hsrv.ls, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          listen(hsrv.ls, 32) == 0, "HTTP server bind/listen");
    int sl = sizeof sa;
    getsockname(hsrv.ls, (struct sockaddr *)&sa, &sl);
    hsrv.port = ntohs(sa.sin_port);
    HANDLE hth = CreateThread(NULL, 0, http_srv_thread, &hsrv, 0, NULL);

    HINTERNET ses = InternetOpenA("SibW2/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    if (ses) {
        test_ftp_seek_size_and_caps(ses);
        test_http_datafile_lock_and_errordlg(ses, hsrv.port);
        test_resolved_hosts_unbounded(hsrv.port);
        test_icu_escape_and_cache_filters_and_caps();
        test_s133_open4_set_option(ses, hsrv.port);
        InternetCloseHandle(ses);
    }

    InterlockedExchange(&hsrv.stop, 1);
    closesocket(hsrv.ls);
    if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
    WSACleanup();

    if (g_fail == 0) {
        printf("TEST_SIB_WININET_W2_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("TEST_SIB_WININET_W2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
