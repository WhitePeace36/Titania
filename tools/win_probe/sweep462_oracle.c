/*
 * sweep462_oracle.c - suite "q1440ftp29": question 40 c (TDR-4): FtpGetFile over a file that is open, hidden, system or read-only, whole and broken off by the server; the server is a thread of this program on 127.0.0.1.
 */
#include <winsock2.h>
#include "run29/member.h"
#include <wininet.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#endif
static SOCKET ls_; static int port_; static volatile LONG cut_; static char seen[600];
static void line_(SOCKET s, const char *t) { send(s, t, (int)strlen(t), 0); }
static DWORD WINAPI talk(void *x)
{
    SOCKET s = (SOCKET)(ULONG_PTR)x, d = INVALID_SOCKET; char b[600]; int n = 0; line_(s, "220 q29\r\n");
    for (;;) { char *e; int r = recv(s, b + n, (int)sizeof b - 1 - n, 0); if (r <= 0) break; n += r; b[n] = 0;
        while ((e = strstr(b, "\r\n")) != NULL) { *e = 0; if (strlen(seen) + strlen(b) + 2 < sizeof seen) { strcat(seen, b); strcat(seen, "/"); }
            if (!strncmp(b, "USER", 4)) line_(s, "331 ok\r\n"); else if (!strncmp(b, "PASS", 4)) line_(s, "230 ok\r\n"); else if (!strncmp(b, "TYPE", 4)) line_(s, "200 ok\r\n"); else if (!strncmp(b, "SIZE", 4)) line_(s, "213 3000\r\n");
            else if (!strncmp(b, "PASV", 4)) { struct sockaddr_in a; int l = sizeof a; char t[80]; if (d != INVALID_SOCKET) closesocket(d); d = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(d, (struct sockaddr *)&a, sizeof a); listen(d, 1); getsockname(d, (struct sockaddr *)&a, &l); l = ntohs(a.sin_port); snprintf(t, 80, "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", l >> 8, l & 255); line_(s, t); }
            else if (!strncmp(b, "RETR", 4)) { char data[3000]; SOCKET c; if (d == INVALID_SOCKET) { line_(s, "425 no\r\n"); } else { memset(data, 'N', sizeof data); line_(s, "150 comes\r\n"); c = accept(d, NULL, NULL); send(c, data, cut_ ? 1500 : 3000, 0); if (cut_) Sleep(200); shutdown(c, 1); closesocket(c); closesocket(d); d = INVALID_SOCKET; line_(s, cut_ ? "426 broken off\r\n" : "226 done\r\n"); } }
            else if (!strncmp(b, "QUIT", 4)) { line_(s, "221 bye\r\n"); closesocket(s); return 0; } else line_(s, "502 no\r\n");
            n -= (int)(e + 2 - b); memmove(b, e + 2, (size_t)n + 1); } }
    closesocket(s); return 0;
}
static DWORD WINAPI serve(void *x) { SOCKET s; (void)x; while ((s = accept(ls_, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, talk, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static DWORD idx_of(const WCHAR *f) { BY_HANDLE_FILE_INFORMATION i; HANDLE h = CreateFileW(f, 0, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; GetFileInformationByHandle(h, &i); CloseHandle(h); return i.nFileIndexLow; }
static void grp_ftp(int arg)
{
    static const char *const n[] = { "normal", "open.share_0", "open.share_read", "open.share_read_write", "open.share_all", "open_for_writing.share_all", "hidden", "system", "read_only", "not_there", "FailIfExists" }; static const DWORD sh[] = { 0, 1, 3, 7 }; int i, k; WSADATA wd; struct sockaddr_in a; int l = sizeof a; HINTERNET in, c; (void)arg;
    WSAStartup(0x202, &wd); ls_ = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(ls_, (struct sockaddr *)&a, sizeof a); listen(ls_, 5); getsockname(ls_, (struct sockaddr *)&a, &l); port_ = ntohs(a.sin_port); CloseHandle(CreateThread(NULL, 0, serve, NULL, 0, NULL));
    for (k = 0; k < 2; k++) for (i = 0; i < 11; i++) if (CASE("%s.%s", k ? "broken_off" : "whole", n[i])) {
        WCHAR f[MAX_PATH], nm[20]; HANDLE h, keep = NULL; static char old[5000], b[5000]; DWORD w, x0 = 0, g = 0, q = 0, e, sr = 0, cb = 0; BOOL r; FILETIME t; SYSTEMTIME s; WIN32_FILE_ATTRIBUTE_DATA d; char txt[100] = ""; BEGIN(); cut_ = k; seen[0] = 0; _snwprintf(nm, 20, L"f%d_%d.bin", k, i); path_in(f, nm); memset(old, 'O', sizeof old);
        if (i != 9) { h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, old, 5000, &w, NULL); memset(&s, 0, sizeof s); s.wYear = 2001; s.wMonth = s.wDay = 5; SystemTimeToFileTime(&s, &t); SetFileTime(h, &t, NULL, NULL); CloseHandle(h); x0 = idx_of(f); SetFileAttributesW(f, i == 6 ? 0x22 : i == 7 ? 0x24 : i == 8 ? 0x21 : 0x20); if (i > 0 && i < 6) keep = CreateFileW(f, i == 5 ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ, i == 5 ? 7 : sh[i - 1], NULL, OPEN_EXISTING, 0, NULL); }
        in = InternetOpenW(L"q29", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0); w = 4000; InternetSetOptionW(in, INTERNET_OPTION_RECEIVE_TIMEOUT, &w, 4); c = InternetConnectW(in, L"127.0.0.1", (INTERNET_PORT)port_, L"u", L"p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0); if (!c) SAY("connect/%lu ", GetLastError()); SetLastError(SEED); r = FtpGetFileW(c, L"a.bin", f, i == 10, 0x20, FTP_TRANSFER_TYPE_BINARY | INTERNET_FLAG_RELOAD, 0); e = GetLastError(); SAY("%d", r); if (e == SEED) SAY(" error=kept"); else SAY(" error=%lu", e);
        cb = 99; if (!r && e == ERROR_INTERNET_EXTENDED_ERROR) { InternetGetLastResponseInfoA(&sr, txt, &cb); SAY(" response=%.12s", txt); } InternetCloseHandle(c); InternetCloseHandle(in); SAY(" RETR=%d SIZE=%d", strstr(seen, "RETR") != NULL, strstr(seen, "SIZE") != NULL);
        if (keep) { SetFilePointer(keep, 0, NULL, 0); g = 0; ReadFile(keep, b, 5000, &g, NULL); SAY(" | the open handle reads %lu of %c", g, g ? b[0] : '-'); CloseHandle(keep); } if (!GetFileAttributesExW(f, 0, &d)) SAY(" | file: none"); else { g = 0; h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, b, 5000, &g, NULL); CloseHandle(h); while (q < g && b[g - 1 - q] == 'O') q++; FileTimeToSystemTime(&d.ftCreationTime, &s); SAY(" | file: %lu bytes, %lu of the old at the end, attributes=%lX created=%s same_file=%d", g, q, d.dwFileAttributes, s.wYear == 2001 ? "2001" : "now", idx_of(f) == x0); }
        put_row(); SetFileAttributesW(f, 0x80); DeleteFileW(f);
    }
}
static const Group groups[] = { { "ftp", grp_ftp, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)evt; (void)over; (void)member; return frame_main(argc, argv, groups, 1, "q1440ftp29"); }
